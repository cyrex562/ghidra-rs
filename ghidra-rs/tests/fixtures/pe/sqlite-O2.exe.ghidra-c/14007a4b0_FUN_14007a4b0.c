
void FUN_14007a4b0(undefined1 *param_1,undefined4 param_2)

{
  do {
    if (param_1 == (undefined1 *)0x0) {
      return;
    }
    while( true ) {
      if ((*(uint *)(param_1 + 4) & 0x41000) == 0) {
        param_1[2] = *param_1;
        *param_1 = 0xaf;
        *(undefined4 *)(param_1 + 0x2c) = param_2;
        return;
      }
      if ((*(uint *)(param_1 + 4) & 0x40000) != 0) break;
      param_1 = *(undefined1 **)(param_1 + 0x10);
      if (param_1 == (undefined1 *)0x0) {
        return;
      }
    }
    param_1 = *(undefined1 **)(*(longlong *)(param_1 + 0x20) + 8);
  } while( true );
}

