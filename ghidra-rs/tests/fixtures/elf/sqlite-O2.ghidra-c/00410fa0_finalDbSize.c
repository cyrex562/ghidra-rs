
uint finalDbSize(long param_1,uint param_2,int param_3)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar5 = *(uint *)(param_1 + 0x38) / 5;
  uVar4 = sqlite3PendingByte / *(uint *)(param_1 + 0x34) + 1;
  uVar1 = 0;
  if (1 < param_2) {
    iVar2 = (param_2 - 2) - (param_2 - 2) % (uVar5 + 1);
    uVar1 = iVar2 + 2;
    if (uVar1 == uVar4) {
      uVar1 = iVar2 + 3;
    }
  }
  uVar1 = uVar5 + (param_3 - param_2) + uVar1;
  uVar3 = (param_2 - param_3) - uVar1 / uVar5;
  uVar3 = uVar3 - ((uint)(uVar4 < param_2) &
                  (uint)CONCAT71((int7)((ulong)uVar1 % (ulong)uVar5 >> 8),uVar3 < uVar4));
  while( true ) {
    uVar1 = 0;
    if (1 < uVar3) {
      iVar2 = (uVar3 - 2) - (uVar3 - 2) % (uVar5 + 1);
      uVar1 = iVar2 + 2;
      if (uVar1 == uVar4) {
        uVar1 = iVar2 + 3;
      }
    }
    if ((uVar3 != uVar4) && (uVar3 != uVar1)) break;
    uVar3 = uVar3 - 1;
  }
  return uVar3;
}

