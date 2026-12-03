
ulonglong FUN_14001f590(ulonglong *param_1,ulonglong *param_2)

{
  ushort uVar1;
  ushort uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar3 = *param_1;
  uVar1 = (ushort)param_1[1];
  uVar5 = 0xffffffffffffffff;
  if (SBORROW8(0,uVar3) || (~uVar1 & 0x7fff) != 0) {
    uVar4 = *param_2;
    uVar2 = (ushort)param_2[1];
    if ((~uVar2 & 0x7fff) != 0 || uVar4 == 0x8000000000000000) {
      if (((((uVar2 | uVar1) & 0x7fff) == 0 && uVar3 == 0) && uVar4 == 0) ||
         (uVar3 == uVar4 && uVar1 == uVar2)) {
        uVar5 = 0;
      }
      else if ((uVar1 & 0x8000) == (uVar2 & 0x8000)) {
        uVar6 = (ulonglong)((uint)param_2[1] & 0xffff);
        uVar5 = (ulonglong)((uint)param_1[1] & 0xffff);
        uVar5 = -(ulonglong)
                 (((uVar1 & 0x8000) != 0) !=
                 (uVar5 < uVar6 || uVar5 - uVar6 < (ulonglong)(uVar3 < uVar4))) | 1;
      }
      else {
        uVar5 = (ulonglong)((short)uVar2 <= (short)uVar1) * 2 - 1;
      }
    }
  }
  return uVar5;
}

