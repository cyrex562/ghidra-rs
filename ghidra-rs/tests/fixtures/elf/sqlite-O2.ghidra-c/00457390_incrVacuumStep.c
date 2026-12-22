
int incrVacuumStep(long param_1,uint param_2,uint param_3,int param_4)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  long in_FS_OFFSET;
  char local_59;
  undefined4 local_58;
  uint local_54;
  long local_50;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar3 = sqlite3PendingByte / *(uint *)(param_1 + 0x34) + 1;
  if (param_3 == 1) {
LAB_004573fc:
    if (param_3 == uVar3) goto LAB_004574d0;
    iVar2 = 0x65;
    if ((*(int *)(*(long *)(*(long *)(param_1 + 0x18) + 0x50) + 0x24) == 0) ||
       (iVar2 = ptrmapGet(param_1,param_3,&local_59,&local_58), iVar2 != 0)) goto LAB_00457463;
    if (local_59 == '\x01') {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10f01,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      iVar2 = 0xb;
      goto LAB_00457463;
    }
    if (local_59 != '\x02') {
      iVar2 = btreeGetPage(param_1,param_3,&local_50,0);
      if (iVar2 != 0) goto LAB_00457463;
      uVar3 = param_2;
      if (param_4 != 0) {
        uVar3 = 0;
      }
      do {
        iVar2 = allocateBtreePage(param_1,&local_48,&local_54,uVar3);
        if (iVar2 != 0) {
          if (local_50 != 0) {
            releasePage_part_0_isra_0(*(undefined8 *)(local_50 + 0x70));
          }
          goto LAB_00457463;
        }
        if (local_48 != 0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(local_48 + 0x70));
        }
      } while ((param_4 != 0) && (param_2 < local_54));
      iVar2 = relocatePage(param_1,local_50,local_59,local_58,local_54,param_4);
      if (local_50 != 0) {
        sqlite3PagerUnrefNotNull(*(undefined8 *)(local_50 + 0x70));
      }
      if (iVar2 != 0) goto LAB_00457463;
      goto LAB_004574d0;
    }
    if (param_4 == 0) {
      iVar2 = allocateBtreePage(param_1,&local_48,&local_50,param_3,1);
      if (iVar2 != 0) goto LAB_00457463;
      if (local_48 != 0) {
        releasePage_part_0_isra_0(*(undefined8 *)(local_48 + 0x70));
      }
      goto LAB_004574d4;
    }
  }
  else {
    iVar2 = (param_3 - 2) - (param_3 - 2) % (*(uint *)(param_1 + 0x38) / 5 + 1);
    uVar1 = iVar2 + 2;
    if (uVar1 == uVar3) {
      uVar1 = iVar2 + 3;
    }
    if (param_3 != uVar1) goto LAB_004573fc;
LAB_004574d0:
    if (param_4 == 0) {
LAB_004574d4:
      uVar3 = sqlite3PendingByte / *(uint *)(param_1 + 0x34) + 1;
      while( true ) {
        do {
          param_3 = param_3 - 1;
        } while (uVar3 == param_3);
        if (param_3 < 2) break;
LAB_004574f6:
        while( true ) {
          iVar2 = (param_3 - 2) - (param_3 - 2) % (*(uint *)(param_1 + 0x38) / 5 + 1);
          uVar1 = iVar2 + 2;
          if (uVar3 == uVar1) {
            uVar1 = iVar2 + 3;
          }
          if (param_3 != uVar1) goto LAB_0045752c;
          param_3 = param_3 - 1;
          if (uVar3 == param_3) break;
          if (param_3 == 1) goto LAB_0045752c;
        }
      }
      if (param_3 == 0) {
        param_3 = (uVar3 != 0xffffffff) - 2;
        goto LAB_004574f6;
      }
      param_3 = 1;
LAB_0045752c:
      *(undefined1 *)(param_1 + 0x23) = 1;
      *(uint *)(param_1 + 0x40) = param_3;
    }
  }
  iVar2 = 0;
LAB_00457463:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar2;
}

