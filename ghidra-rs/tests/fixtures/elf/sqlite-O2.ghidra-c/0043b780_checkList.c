
void checkList(long *param_1,int param_2,uint param_3,int param_4)

{
  uint *puVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  long lVar5;
  char *pcVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint *puVar10;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_3 == 0) {
    iVar7 = 0;
    if (param_4 != 0) goto LAB_0043b9b4;
  }
  else {
    lVar2 = param_1[4];
    iVar7 = param_4;
    do {
      while( true ) {
        if ((*(int *)((long)param_1 + 0x1c) == 0) || (iVar3 = checkRef(param_1,param_3), iVar3 != 0)
           ) goto joined_r0x0043ba22;
        iVar3 = iVar7 + -1;
        iVar4 = (**(code **)(param_1[1] + 0x108))(param_1[1],param_3,&local_48,0);
        if (iVar4 != 0) {
          checkAppendMsg(param_1,"failed to get page %d",param_3);
          iVar7 = iVar3;
          goto joined_r0x0043ba22;
        }
        lVar5 = *param_1;
        puVar1 = *(uint **)(local_48 + 8);
        if (param_2 != 0) break;
        if (*(char *)(lVar5 + 0x21) == '\0') {
          uVar8 = *puVar1;
          param_3 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
          iVar7 = iVar3;
        }
        else {
          if (iVar3 != 0) {
            uVar8 = *puVar1;
            checkPtrmap(param_1,uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 |
                                uVar8 << 0x18,4);
            iVar7 = iVar3;
            goto LAB_0043b806;
          }
          uVar8 = *puVar1;
          iVar7 = 0;
          param_3 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
        }
LAB_0043b890:
        sqlite3PagerUnrefNotNull();
        if (uVar8 == 0) goto joined_r0x0043ba22;
      }
      uVar8 = puVar1[1];
      uVar8 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
      if (*(char *)(lVar5 + 0x21) != '\0') {
        checkPtrmap(param_1,param_3,2);
        lVar5 = *param_1;
      }
      if ((*(uint *)(lVar5 + 0x38) >> 2) - 2 < uVar8) {
        checkAppendMsg(param_1,"freelist leaf count too big on page %d",param_3);
        iVar7 = iVar7 + -2;
      }
      else {
        if (0 < (int)uVar8) {
          puVar10 = puVar1 + 2;
          while( true ) {
            uVar9 = *puVar10;
            uVar9 = uVar9 >> 0x18 | (uVar9 & 0xff0000) >> 8 | (uVar9 & 0xff00) << 8 | uVar9 << 0x18;
            if (*(char *)(lVar5 + 0x21) != '\0') {
              checkPtrmap(param_1,uVar9,2);
            }
            puVar10 = puVar10 + 1;
            checkRef(param_1,uVar9);
            if (puVar1 + (ulong)(uVar8 - 1) + 3 == puVar10) break;
            lVar5 = *param_1;
          }
        }
        iVar7 = iVar3 - uVar8;
      }
LAB_0043b806:
      uVar8 = *puVar1;
      param_3 = uVar8 >> 0x18 | (uVar8 & 0xff0000) >> 8 | (uVar8 & 0xff00) << 8 | uVar8 << 0x18;
      if (local_48 != 0) goto LAB_0043b890;
    } while (uVar8 != 0);
joined_r0x0043ba22:
    if ((iVar7 != 0) && ((int)param_1[4] == (int)lVar2)) {
      iVar7 = param_4 - iVar7;
LAB_0043b9b4:
      pcVar6 = "overflow list length";
      if (param_2 != 0) {
        pcVar6 = "size";
      }
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        checkAppendMsg(param_1,"%s is %d but should be %d",pcVar6,iVar7,param_4);
        return;
      }
      goto LAB_0043ba3e;
    }
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0043ba3e:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

