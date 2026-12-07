{ pkgs, ... }:
{
  packages = with pkgs; [
    file
    libgccjit
    patchelf
    bun
    nodejs
  ];

  enterShell = ''
    export LD_LIBRARY_PATH=${pkgs.libgccjit}/lib:$LD_LIBRARY_PATH

    bun install

    # wrangler, @cloudflare/vite-plugin and the test harness's miniflare each
    # ship their own prebuilt workerd; NixOS needs every copy patched.
    find node_modules -path '*workerd-linux-64/bin/workerd' -type f 2>/dev/null | while read -r workerd; do
      ${pkgs.patchelf}/bin/patchelf --set-interpreter ${pkgs.glibc}/lib/ld-linux-x86-64.so.2 "$workerd"
    done
  '';
}
