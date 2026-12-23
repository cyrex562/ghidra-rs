
ulong isSelfJoinView(long param_1,ulong param_2)

{
  ulong uVar1;
  byte bVar2;
  long lVar3;
  byte *pbVar4;
  long lVar5;
  byte *pbVar6;
  
  if ((*(byte *)(*(long *)(param_2 + 0x28) + 7) & 1) != 0) {
    return 0;
  }
  uVar1 = param_1 + 8;
joined_r0x010b9bdc:
  if (param_2 <= uVar1) {
    return 0;
  }
  lVar3 = *(long *)(uVar1 + 0x28);
  if ((((lVar3 != 0) && ((*(ushort *)(uVar1 + 0x3d) >> 4 & 1) == 0)) &&
      (pbVar4 = *(byte **)(uVar1 + 0x10), pbVar4 != (byte *)0x0)) &&
     ((lVar5 = *(long *)(*(long *)(uVar1 + 0x20) + 0x60),
      lVar5 == *(long *)(*(long *)(param_2 + 0x20) + 0x60) &&
      (pbVar6 = *(byte **)(param_2 + 0x10), pbVar6 != (byte *)0x0)))) {
    do {
      bVar2 = *pbVar4;
      if (bVar2 == *pbVar6) {
        if (bVar2 == 0) goto code_r0x010b9c68;
      }
      else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[*pbVar6]) break;
      pbVar4 = pbVar4 + 1;
      pbVar6 = pbVar6 + 1;
    } while( true );
  }
  goto LAB_010b9bf4;
code_r0x010b9c68:
  if (((lVar5 != 0) || (*(int *)(*(long *)(param_2 + 0x28) + 0x10) == *(int *)(lVar3 + 0x10))) &&
     ((*(byte *)(lVar3 + 7) & 1) == 0)) {
    return uVar1;
  }
LAB_010b9bf4:
  uVar1 = uVar1 + 0x70;
  goto joined_r0x010b9bdc;
}

