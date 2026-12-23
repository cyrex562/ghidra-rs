
ulong128 __multi3(ulong128 param_1,ulong128 param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar3 = (ulonglong)param_2;
  uVar2 = (ulonglong)param_1;
  uVar4 = (uVar3 & 0xffffffff) * (uVar2 & 0xffffffff);
  uVar5 = (uVar4 >> 0x20) + (uVar3 & 0xffffffff) * (uVar2 >> 0x20);
  uVar1 = (uVar3 >> 0x20) * (uVar2 & 0xffffffff) + (uVar5 & 0xffffffff);
  return CONCAT88(SUB168((undefined1  [16])param_1 >> 0x40,0) * uVar3 +
                  SUB168((undefined1  [16])param_2 >> 0x40,0) * uVar2 +
                  (uVar3 >> 0x20) * (uVar2 >> 0x20) + (uVar5 >> 0x20) + (uVar1 >> 0x20),
                  uVar4 & 0xffffffff | uVar1 << 0x20);
}

