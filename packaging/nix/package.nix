{
  lib,
  rustPlatform,
  makeWrapper,
  patchelf,
  # loaded at runtime with dlopen by the GUI toolkit (winit/glow)
  libGL,
  libxkbcommon,
  wayland,
  libx11,
  libxcursor,
  libxi,
  libxrandr,
  # programs it runs
  fontconfig,
  freerdp,
  iproute2,
  openssh,
  xdg-utils,
  xray,
  # glyph fallbacks
  dejavu_fonts,
  noto-fonts,
}:
let
  runtimeLibs = [
    libGL
    libxkbcommon
    wayland
    libx11
    libxcursor
    libxi
    libxrandr
  ];
  runtimeTools = [
    fontconfig # fc-match
    freerdp
    iproute2 # ss
    openssh
    xdg-utils
    xray
  ];
in
rustPlatform.buildRustPackage {
  pname = "rustxterm";
  version = (lib.importTOML ../../Cargo.toml).package.version;

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../Cargo.toml
      ../../Cargo.lock
      ../../src
      ../../assets
    ];
  };

  cargoLock.lockFile = ../../Cargo.lock;

  nativeBuildInputs = [
    makeWrapper
    patchelf
  ];

  # NixOS has no /usr/share/fonts
  postPatch = ''
    substituteInPlace src/main.rs \
      --replace-fail /usr/share/fonts/TTF/DejaVuSansMono.ttf ${dejavu_fonts}/share/fonts/truetype/DejaVuSansMono.ttf \
      --replace-fail /usr/share/fonts/noto/NotoSansSymbols2-Regular.ttf ${noto-fonts}/share/fonts/noto/NotoSansSymbols2-Regular.otf
  '';

  postInstall = ''
    install -Dm644 assets/rustxterm.desktop -t $out/share/applications
    install -Dm644 assets/rustxterm.svg -t $out/share/icons/hicolor/scalable/apps
  '';

  # An rpath rather than LD_LIBRARY_PATH, which every program started from a
  # terminal tab would inherit.
  postFixup = ''
    patchelf --add-rpath ${lib.makeLibraryPath runtimeLibs} $out/bin/rustxterm
    wrapProgram $out/bin/rustxterm --suffix PATH : ${lib.makeBinPath runtimeTools}
  '';

  passthru = { inherit runtimeLibs runtimeTools; };

  meta = {
    description = "Dark-themed MobaXterm-style terminal with SSH, SFTP, RDP/VNC launchers, tunnels, macros and a password vault";
    homepage = "https://git.paya.dev/paya/rustxterm";
    license = lib.licenses.mit;
    mainProgram = "rustxterm";
    platforms = lib.platforms.linux;
  };
}
