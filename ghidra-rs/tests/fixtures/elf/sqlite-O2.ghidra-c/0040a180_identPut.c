
void identPut(long param_1,int *param_2,byte *param_3)

{
  int iVar1;
  byte bVar2;
  bool bVar3;
  char cVar4;
  int iVar5;
  ulong uVar6;
  byte *pbVar7;
  byte *pbVar8;
  long lVar9;
  uint uVar10;
  byte bVar11;
  long in_FS_OFFSET;
  int local_24;
  long local_20;
  
  bVar11 = *param_3;
  iVar5 = *param_2;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (bVar11 == 0) {
LAB_0040a1e9:
    *(undefined1 *)(param_1 + iVar5) = 0x22;
    bVar11 = *param_3;
    iVar5 = iVar5 + 1;
    if (bVar11 != 0) {
      bVar3 = true;
      pbVar8 = param_3 + 1;
      goto LAB_0040a252;
    }
  }
  else {
    uVar10 = 0;
    uVar6 = (ulong)bVar11;
    pbVar8 = param_3 + 1;
    do {
      cVar4 = (char)uVar6;
      if (((sqlite3CtypeMap[uVar6] & 6) == 0) && (cVar4 != '_')) break;
      bVar2 = *pbVar8;
      uVar6 = (ulong)bVar2;
      pbVar8 = pbVar8 + 1;
      uVar10 = uVar10 + 1;
      cVar4 = '\0';
    } while (bVar2 != 0);
    if ((sqlite3CtypeMap[bVar11] & 4) != 0) goto LAB_0040a1e9;
    local_24 = 0x3b;
    if ((int)uVar10 < 2) {
      if (((uVar10 & 1) != 0) && (cVar4 == '\0')) goto LAB_0040a31d;
      goto LAB_0040a1e9;
    }
    keywordCode_part_0_constprop_0(param_3,uVar10,&local_24);
    if ((local_24 != 0x3b) || (cVar4 != '\0')) goto LAB_0040a1e9;
LAB_0040a31d:
    bVar3 = false;
    pbVar8 = param_3 + 1;
LAB_0040a252:
    while( true ) {
      pbVar7 = pbVar8;
      iVar1 = iVar5 + 1;
      *(byte *)(param_1 + iVar5) = bVar11;
      if (*param_3 == 0x22) {
        iVar5 = iVar5 + 2;
        *(undefined1 *)(param_1 + iVar1) = 0x22;
        bVar11 = *pbVar7;
      }
      else {
        bVar11 = *pbVar7;
        iVar5 = iVar1;
      }
      if (bVar11 == 0) break;
      pbVar8 = pbVar7 + 1;
      param_3 = pbVar7;
    }
    if (!bVar3) goto LAB_0040a27d;
  }
  lVar9 = (long)iVar5;
  iVar5 = iVar5 + 1;
  *(undefined1 *)(param_1 + lVar9) = 0x22;
LAB_0040a27d:
  *(undefined1 *)(param_1 + iVar5) = 0;
  *param_2 = iVar5;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

