
int getAndInitPage(long *param_1,undefined8 param_2,long *param_3,long param_4,undefined4 param_5)

{
  char *pcVar1;
  undefined8 uVar2;
  char cVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  uVar6 = (uint)param_2;
  if (*(uint *)(param_1 + 8) < uVar6) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x108c0,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_0042bd74:
    iVar4 = 0xb;
LAB_0042bd79:
    if (param_4 == 0) goto LAB_0042bd28;
  }
  else {
    iVar4 = (**(code **)(*param_1 + 0x108))(*param_1,param_2,&local_28,param_5);
    if (iVar4 != 0) goto LAB_0042bd79;
    pcVar1 = *(char **)(local_28 + 0x10);
    *param_3 = (long)pcVar1;
    if (*pcVar1 == '\0') {
      if (uVar6 != *(uint *)(pcVar1 + 4)) {
        uVar2 = *(undefined8 *)(local_28 + 8);
        *(long *)(pcVar1 + 0x70) = local_28;
        cVar3 = '\0';
        if (uVar6 == 1) {
          cVar3 = 'd';
        }
        *(long **)(pcVar1 + 0x48) = param_1;
        *(undefined8 *)(pcVar1 + 0x50) = uVar2;
        *(uint *)(pcVar1 + 4) = uVar6;
        pcVar1[9] = cVar3;
      }
      iVar5 = btreeInitPage();
      if (iVar5 != 0) {
        if (*param_3 != 0) {
          sqlite3PagerUnrefNotNull(*(undefined8 *)(*param_3 + 0x70));
        }
        goto LAB_0042bd74;
      }
    }
    if ((param_4 == 0) ||
       ((*(short *)(*param_3 + 0x18) != 0 && (*(char *)(*param_3 + 1) == *(char *)(param_4 + 0x55)))
       )) goto LAB_0042bd28;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x108d5,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    if (*param_3 != 0) {
      sqlite3PagerUnrefNotNull(*(undefined8 *)(*param_3 + 0x70));
    }
    iVar4 = 0xb;
  }
  cVar3 = *(char *)(param_4 + 0x54) + -1;
  *(char *)(param_4 + 0x54) = cVar3;
  *(undefined8 *)(param_4 + 0x88) = *(undefined8 *)(param_4 + 0x90 + (long)cVar3 * 8);
LAB_0042bd28:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4;
}

