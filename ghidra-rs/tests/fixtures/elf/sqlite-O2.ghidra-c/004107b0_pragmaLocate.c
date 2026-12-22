
undefined ** pragmaLocate(long param_1)

{
  byte bVar1;
  long lVar2;
  int iVar3;
  char *pcVar4;
  int iVar5;
  int iVar6;
  
  pcVar4 = "integrity_check";
  iVar6 = 0;
  iVar5 = 0x41;
  iVar3 = 0x41;
  while (iVar5 = iVar5 / 2, param_1 == 0) {
    if (pcVar4 == (char *)0x0) {
LAB_00410822:
      if (iVar3 < iVar6) {
        return (undefined **)0x0;
      }
      return &aPragmaName + (long)iVar5 * 3;
    }
LAB_00410875:
    iVar3 = iVar5 + -1;
    if (iVar3 < iVar6) {
      return (undefined **)0x0;
    }
    iVar5 = iVar3 + iVar6;
    pcVar4 = (&aPragmaName)[(long)(iVar5 / 2) * 3];
  }
LAB_004107ed:
  if (pcVar4 != (char *)0x0) {
    lVar2 = 0;
    do {
      bVar1 = *(byte *)(param_1 + lVar2);
      if (bVar1 == pcVar4[lVar2]) {
        if (bVar1 == 0) goto LAB_00410822;
      }
      else if ((uint)(byte)sqlite3UpperToLower[bVar1] !=
               (uint)(byte)sqlite3UpperToLower[(byte)pcVar4[lVar2]]) goto LAB_00410840;
      lVar2 = lVar2 + 1;
    } while( true );
  }
  goto LAB_00410842;
LAB_00410840:
  if ((int)((uint)(byte)sqlite3UpperToLower[bVar1] -
           (uint)(byte)sqlite3UpperToLower[(byte)pcVar4[lVar2]]) < 0) goto LAB_00410875;
LAB_00410842:
  iVar6 = iVar5 + 1;
  if (iVar3 < iVar6) {
    return (undefined **)0x0;
  }
  iVar5 = (iVar3 + iVar6) / 2;
  pcVar4 = (&aPragmaName)[(long)iVar5 * 3];
  goto LAB_004107ed;
}

