
ulong128 __lshrti3(ulong128 param_1,int param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  
  uVar1 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar2 = (ulonglong)(uint)param_2;
  if (param_2 < 0x40) {
    if (param_2 != 0) {
      return CONCAT88(uVar1 >> (uVar2 & 0x3f),
                      uVar1 << ((ulonglong)(uint)-param_2 & 0x3f) |
                      (ulonglong)param_1 >> (uVar2 & 0x3f));
    }
  }
  else {
    param_1._8_8_ = 0;
    param_1._0_8_ = uVar1 >> (uVar2 & 0x3f);
  }
  return param_1;
}

