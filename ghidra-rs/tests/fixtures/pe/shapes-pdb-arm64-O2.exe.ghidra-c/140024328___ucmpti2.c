
int __ucmpti2(ulong128 param_1,ulong128 param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  
  uVar2 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar1 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar3 = (uint)(!CARRY8(uVar2,~uVar1) &&
                !CARRY8(uVar2 + ~uVar1,(ulonglong)((ulonglong)param_1 <= (ulonglong)param_2)));
  if (!CARRY8(uVar1,~uVar2) &&
      !CARRY8(uVar1 + ~uVar2,(ulonglong)((ulonglong)param_2 <= (ulonglong)param_1))) {
    uVar3 = 0xffffffff;
  }
  return uVar3 + 1;
}

