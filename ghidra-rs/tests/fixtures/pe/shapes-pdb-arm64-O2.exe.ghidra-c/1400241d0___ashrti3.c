
ulong128 __ashrti3(ulong128 param_1,int param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  
  lVar1 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar2 = (ulonglong)(uint)param_2;
  if (param_2 < 0x40) {
    if (param_2 != 0) {
      return CONCAT88(lVar1 >> (uVar2 & 0x3f),
                      lVar1 << ((ulonglong)(uint)-param_2 & 0x3f) |
                      (ulonglong)param_1 >> (uVar2 & 0x3f));
    }
  }
  else {
    param_1._8_8_ = lVar1 >> 0x3f;
    param_1._0_8_ = lVar1 >> (uVar2 & 0x3f);
  }
  return param_1;
}

