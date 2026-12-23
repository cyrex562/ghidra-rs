
undefined4 FUN_18001be8c(ushort param_1,ushort param_2)

{
  undefined4 uVar1;
  ulonglong *puVar2;
  
  puVar2 = &DAT_18002c1e0;
  if (((0x7c00 < (param_1 & 0x7fff)) || (0x7c00 < (param_2 & 0x7fff))) ||
     (puVar2 = &DAT_18002c1e8, (param_2 & 0x7fff) == 0 && (param_1 & 0x7fff) == 0))
  goto LAB_18001bf08;
  if ((short)(param_2 & param_1) < 0) {
    if ((short)param_1 <= (short)param_2) goto LAB_18001befc;
  }
  else if ((short)param_2 <= (short)param_1) {
LAB_18001befc:
    puVar2 = &DAT_18002c1e8;
    if (param_1 != param_2) {
      puVar2 = &DAT_18002c1f8;
    }
    goto LAB_18001bf08;
  }
  puVar2 = &DAT_18002c1f0;
LAB_18001bf08:
  uVar1 = (undefined4)*puVar2;
  if ((*puVar2 & 0x100000000) == 0) {
    uVar1 = 1;
  }
  return uVar1;
}

