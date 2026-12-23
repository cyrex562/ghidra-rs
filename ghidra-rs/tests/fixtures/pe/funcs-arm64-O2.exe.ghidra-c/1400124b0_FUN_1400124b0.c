
undefined1  [16] FUN_1400124b0(ulonglong param_1,ushort param_2,ulonglong param_3,ushort param_4)

{
  unkuint10 *pVar1;
  undefined1 auVar2 [16];
  ulonglong local_30;
  ushort local_28;
  ulonglong local_20;
  ushort local_18;
  
  pVar1 = (unkuint10 *)&local_30;
  local_28 = param_2;
  local_30 = param_1;
  local_20 = param_3;
  local_18 = param_4;
  if (((~param_2 & 0x7fff) != 0) || (param_1 == 0x8000000000000000)) {
    if (((~param_4 & 0x7fff) == 0) && (param_3 != 0x8000000000000000)) goto LAB_140012570;
    if ((short)(param_4 ^ param_2) < 0) {
      pVar1 = (unkuint10 *)&local_20;
      if ((param_2 & 0x8000) == 0) {
        pVar1 = (unkuint10 *)&local_30;
      }
      goto LAB_140012570;
    }
    if (((((((param_2 ^ 0xffff) & 0x7fff) == 0) && (param_1 != 0x8000000000000000)) ||
         ((((param_4 ^ 0xffff) & 0x7fff) == 0 && (param_3 != 0x8000000000000000)))) ||
        (!((param_1 != 0 || param_3 != 0) || ((param_4 | param_2) & 0x7fff) != 0))) ||
       ((param_1 == param_3 && (param_2 == param_4)))) goto LAB_140012570;
    if ((param_2 & 0x8000) == (param_4 & 0x8000)) {
      if (((param_2 & 0x8000) != 0) ==
          (!CARRY8((ulonglong)param_2,~(ulonglong)param_4) &&
          !CARRY8((ulonglong)param_2 + ~(ulonglong)param_4,(ulonglong)(param_3 <= param_1))))
      goto LAB_140012570;
    }
    else if ((short)param_4 <= (short)param_2) goto LAB_140012570;
  }
  pVar1 = (unkuint10 *)&local_20;
LAB_140012570:
  auVar2._10_6_ = 0;
  auVar2._0_10_ = *pVar1;
  return auVar2;
}

