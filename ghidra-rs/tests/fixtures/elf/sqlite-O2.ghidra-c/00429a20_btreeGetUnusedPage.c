
undefined8 btreeGetUnusedPage(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  short sVar1;
  undefined1 *puVar2;
  undefined8 uVar3;
  long lVar4;
  undefined8 uVar5;
  undefined1 uVar6;
  int iVar7;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar5 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28);
  if ((int)uVar5 == 0) {
    puVar2 = *(undefined1 **)(local_28 + 0x10);
    iVar7 = (int)param_2;
    if (iVar7 == *(int *)(puVar2 + 4)) {
      lVar4 = *(long *)(puVar2 + 0x70);
      *param_3 = puVar2;
      sVar1 = *(short *)(lVar4 + 0x36);
    }
    else {
      uVar3 = *(undefined8 *)(local_28 + 8);
      *(long *)(puVar2 + 0x70) = local_28;
      *(long **)(puVar2 + 0x48) = param_1;
      *(undefined8 *)(puVar2 + 0x50) = uVar3;
      uVar6 = 0;
      if (iVar7 == 1) {
        uVar6 = 100;
      }
      *(int *)(puVar2 + 4) = iVar7;
      puVar2[9] = uVar6;
      *param_3 = puVar2;
      sVar1 = *(short *)(local_28 + 0x36);
    }
    if (sVar1 < 2) {
      *puVar2 = 0;
    }
    else {
      sqlite3PagerUnrefNotNull();
      *param_3 = 0;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10917,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      uVar5 = 0xb;
    }
  }
  else {
    *param_3 = 0;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
}

