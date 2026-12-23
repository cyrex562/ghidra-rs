
void FUN_10002d90(undefined4 *param_1,uint param_2)

{
  uint uVar1;
  undefined4 *puVar2;
  
  if (0x20 < param_2) {
    *param_1 = 0;
    param_1[1] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
    param_1[2] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
    param_1[3] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
    uVar1 = (int)param_1 + (param_2 - (int)((uint)param_1 & 0xfffffff0)) + -0x11 >> 4;
    puVar2 = (undefined4 *)((uint)param_1 & 0xfffffff0);
    do {
      puVar2[4] = 0;
      puVar2[5] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
      puVar2[6] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
      puVar2[7] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
      uVar1 = uVar1 - 1;
      puVar2 = puVar2 + 4;
    } while (uVar1 != 0);
    *(undefined4 *)((int)param_1 + (param_2 - 0x10)) = 0;
    *(undefined4 *)((int)param_1 + (param_2 - 0xc)) =
         *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
    *(undefined4 *)((int)param_1 + (param_2 - 8)) =
         *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
    *(undefined4 *)((int)param_1 + (param_2 - 4)) =
         *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
    return;
  }
  if (param_2 != 0) {
    if (4 < param_2) {
      if (param_2 < 9) {
        *param_1 = 0;
        *(undefined4 *)((int)param_1 + (param_2 - 4)) = 0;
        return;
      }
      if (param_2 < 0x11) {
        param_1[1] = 0;
        *param_1 = 0;
        *(undefined4 *)((int)param_1 + (param_2 - 4)) = 0;
        *(undefined4 *)((int)param_1 + (param_2 - 8)) = 0;
        return;
      }
      *param_1 = 0;
      param_1[1] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
      param_1[2] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
      param_1[3] = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
      *(undefined4 *)((int)param_1 + (param_2 - 0x10)) = 0;
      *(undefined4 *)((int)param_1 + (param_2 - 0xc)) =
           *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
      *(undefined4 *)((int)param_1 + (param_2 - 8)) =
           *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
      *(undefined4 *)((int)param_1 + (param_2 - 4)) =
           *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
      return;
    }
    if (param_2 < 3) {
      *(undefined1 *)param_1 = 0;
      *(undefined1 *)((int)param_1 + (param_2 - 1)) = 0;
      return;
    }
    *(undefined2 *)param_1 = 0;
    *(undefined2 *)((int)param_1 + (param_2 - 2)) = 0;
  }
  return;
}

