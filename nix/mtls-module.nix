self:
{ config, lib, pkgs, ... }:
let
  inherit (lib) mkOption types;
  cfg = config.services.hush-mtls;
  hush = "${cfg.package}/bin/hush";

  peer = types.strMatching "spiffe://[a-z0-9-]+(/[A-Za-z0-9._-]+)+";
  unitName = types.strMatching "[a-z0-9]([a-z0-9-]*[a-z0-9])?";

  attrsOfNamed = options: types.addCheck (types.attrsOf (types.submodule { inherit options; })) (v: lib.all unitName.check (lib.attrNames v));

  socketPath = name: "/run/hush-mtls/${name}.sock";

  common = {
    after = [ "network-online.target" "hush-workload.socket" ];
    wants = [ "network-online.target" ];
    wantedBy = [ "multi-user.target" ];
    startLimitIntervalSec = 0;
    serviceConfig = {
      Type = "exec";
      DynamicUser = true;
      Restart = "always";
      RestartSec = 5;
      UMask = "0077";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      PrivateDevices = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      ProtectControlGroups = true;
      ProtectClock = true;
      ProtectHostname = true;
      RestrictNamespaces = true;
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = [ "@system-service" "~@privileged @resources" ];
      SystemCallErrorNumber = "EPERM";
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
      LimitNOFILE = 65536;
      MemoryMax = "256M";
      TasksMax = 64;
    };
  };
in
{
  options.services.hush-mtls = {
    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "hush.packages.\${system}.default";
    };

    dial = mkOption {
      default = { };
      description = "Local sockets whose bytes go to a named peer over mutual TLS. `<name>` connects as /node/<node>/unit/hush-mtls-dial-<name>.service.";
      type = attrsOfNamed {
        peer = mkOption { type = peer; description = "The SPIFFE ID the other end must have."; };
        to = mkOption { type = types.str; description = "host:port of the other end."; };
        group = mkOption { type = types.str; description = "The group that may open /run/hush-mtls/<name>.sock."; };
      };
    };

    accept = mkOption {
      default = { };
      description = "Addresses that take mutual TLS from named peers and pass the bytes on. `<name>` answers as /node/<node>/unit/hush-mtls-accept-<name>.service.";
      type = attrsOfNamed {
        peers = mkOption { type = types.nonEmptyListOf peer; description = "The SPIFFE IDs that may connect."; };
        listen = mkOption { type = types.str; description = "host:port."; };
        to = mkOption { type = types.str; description = "Unix socket path or host:port that gets the bytes."; };
        groups = mkOption { type = types.listOf types.str; default = [ ]; description = "Groups the unit needs to open `to`."; };
      };
    };
  };

  config = lib.mkIf (cfg.dial != { } || cfg.accept != { }) {
    assertions = [{
      assertion = config.services.hush-workload.enable;
      message = "services.hush-mtls takes its certificates from services.hush-workload; enable it";
    }];

    systemd.sockets = lib.mapAttrs' (name: d: lib.nameValuePair "hush-mtls-dial-${name}" {
      description = "the way to ${d.peer}";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = socketPath name;
        SocketGroup = d.group;
        SocketMode = "0660";
        DirectoryMode = "0755";
        Accept = false;
      };
    }) cfg.dial;

    systemd.services = lib.mapAttrs' (name: d: lib.nameValuePair "hush-mtls-dial-${name}" (lib.recursiveUpdate common {
      description = "mutual TLS to ${d.peer}";
      requires = [ "hush-mtls-dial-${name}.socket" ];
      after = common.after ++ [ "hush-mtls-dial-${name}.socket" ];
      serviceConfig.ExecStart = lib.escapeShellArgs [ hush "workload" "dial" "--peer" d.peer "--to" d.to ];
    })) cfg.dial // lib.mapAttrs' (name: a: lib.nameValuePair "hush-mtls-accept-${name}" (lib.recursiveUpdate common {
      description = "mutual TLS in front of ${a.to}";
      serviceConfig.ExecStart = lib.escapeShellArgs ([ hush "workload" "accept" "--listen" a.listen "--to" a.to ] ++ lib.concatMap (p: [ "--peer" p ]) a.peers);
      serviceConfig.SupplementaryGroups = a.groups;
    })) cfg.accept;
  };
}
