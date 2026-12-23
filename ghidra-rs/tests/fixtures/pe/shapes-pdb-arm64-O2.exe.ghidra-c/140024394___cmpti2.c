
int __cmpti2(ulong128 param_1,ulong128 param_2)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  uint uVar5;
  
  uVar4 = SUB168((undefined1  [16])param_2 >> 0x40,0);
  uVar3 = (ulonglong)param_2;
  uVar2 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar1 = (ulonglong)param_1;
  uVar5 = (uint)((longlong)(uVar4 - (uVar2 + (uVar1 > uVar3))) < 0 !=
                (SCARRY8(uVar4,~uVar2) != SCARRY8(uVar4 + ~uVar2,(ulonglong)(uVar1 <= uVar3))));
  if ((longlong)(uVar2 - (uVar4 + (uVar3 > uVar1))) < 0 !=
      (SCARRY8(uVar2,~uVar4) != SCARRY8(uVar2 + ~uVar4,(ulonglong)(uVar3 <= uVar1)))) {
    uVar5 = 0xffffffff;
  }
  return uVar5 + 1;
}

