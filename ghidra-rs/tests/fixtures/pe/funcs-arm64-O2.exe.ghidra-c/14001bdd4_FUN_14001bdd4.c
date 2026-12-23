
undefined4 FUN_14001bdd4(ushort param_1,ushort param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_14002c2d0;
  if (((0x7c00 < (param_1 & 0x7fff)) || (0x7c00 < (param_2 & 0x7fff))) ||
     (puVar2 = &DAT_14002c2d8, (param_2 & 0x7fff) == 0 && (param_1 & 0x7fff) == 0))
  goto LAB_14001be50;
  if ((short)(param_2 & param_1) < 0) {
    if ((short)param_1 <= (short)param_2) goto LAB_14001be44;
  }
  else if ((short)param_2 <= (short)param_1) {
LAB_14001be44:
    puVar2 = &DAT_14002c2d8;
    if (param_1 != param_2) {
      puVar2 = &DAT_14002c2e8;
    }
    goto LAB_14001be50;
  }
  puVar2 = &DAT_14002c2e0;
LAB_14001be50:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

