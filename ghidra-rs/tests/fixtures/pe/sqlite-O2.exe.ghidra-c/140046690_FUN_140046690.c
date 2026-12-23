
undefined8
FUN_140046690(longlong param_1,uint param_2,int param_3,undefined8 param_4,undefined1 *param_5)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  longlong lVar4;
  
  lVar1 = *(longlong *)(param_1 + 8);
  if ((param_3 != 0) && (*(longlong *)(lVar1 + 0x88) == 0)) {
    puVar2 = FUN_1400298a0(*(int *)(lVar1 + 0x34));
    *(undefined8 **)(lVar1 + 0x88) = puVar2;
    if (puVar2 == (undefined8 *)0x0) {
      return 7;
    }
    *puVar2 = 0;
    *(longlong *)(lVar1 + 0x88) = *(longlong *)(lVar1 + 0x88) + 4;
  }
  if (param_2 < 2) {
    if (param_2 == 0) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x11196);
      return 0xb;
    }
    param_2 = (uint)(*(int *)(lVar1 + 0x40) != 0);
  }
  *(uint *)(param_5 + 0x50) = param_2;
  param_5[0x54] = 0xff;
  *(undefined8 *)(param_5 + 0x80) = param_4;
  *(longlong *)(param_5 + 8) = param_1;
  *(longlong *)(param_5 + 0x20) = lVar1;
  param_5[1] = param_3 != 0;
  param_5[2] = (param_3 == 0) * '\x02';
  lVar4 = *(longlong *)(lVar1 + 0x10);
  if (lVar4 == 0) {
    uVar3 = 0;
  }
  else {
    do {
      if (*(uint *)(lVar4 + 0x50) == param_2) {
        *(byte *)(lVar4 + 1) = *(byte *)(lVar4 + 1) | 0x20;
        param_5[1] = param_5[1] | 0x20;
      }
      lVar4 = *(longlong *)(lVar4 + 0x28);
    } while (lVar4 != 0);
    uVar3 = *(undefined8 *)(lVar1 + 0x10);
  }
  *(undefined8 *)(param_5 + 0x28) = uVar3;
  *(undefined1 **)(lVar1 + 0x10) = param_5;
  *param_5 = 1;
  return 0;
}

