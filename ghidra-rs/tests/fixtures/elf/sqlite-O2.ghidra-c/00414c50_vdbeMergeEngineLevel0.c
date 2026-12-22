
ulong vdbeMergeEngineLevel0(long param_1,int param_2,long *param_3,undefined8 *param_4)

{
  int iVar1;
  uint uVar2;
  int *piVar3;
  ulong uVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  long *plVar8;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar5 = *param_3;
  piVar3 = (int *)vdbeMergeEngineNew(param_2);
  *param_4 = piVar3;
  if (piVar3 == (int *)0x0) {
    uVar2 = 7;
  }
  else {
    if (param_2 < 1) {
      uVar4 = 0;
      goto LAB_00414d99;
    }
    lVar7 = 0;
    do {
      plVar8 = (long *)(*(long *)(piVar3 + 6) + lVar7 * 0x50);
      uVar4 = vdbePmaReaderSeek(param_1,plVar8,param_1 + 0x48);
      if ((int)uVar4 != 0) {
        lVar5 = plVar8[1];
        goto LAB_00414cdb;
      }
      local_48 = 0;
      uVar4 = vdbePmaReadVarint_constprop_0(plVar8,&local_48);
      lVar5 = local_48 + *plVar8;
      plVar8[1] = lVar5;
      if ((int)uVar4 != 0) goto LAB_00414cdb;
      uVar4 = vdbePmaReaderNext(plVar8);
      iVar1 = (int)lVar7;
      lVar5 = plVar8[1];
      lVar7 = lVar7 + 1;
    } while (iVar1 + 1 < param_2 && (int)uVar4 == 0);
    if ((int)uVar4 == 0) goto LAB_00414d99;
LAB_00414cdb:
    uVar2 = (uint)uVar4;
    if (0 < *piVar3) {
      lVar7 = 0;
      do {
        uVar2 = (uint)uVar4;
        lVar6 = lVar7 + 1;
        vdbePmaReaderClear(lVar7 * 0x50 + *(long *)(piVar3 + 6));
        uVar4 = uVar4 & 0xffffffff;
        lVar7 = lVar6;
      } while ((int)lVar6 < *piVar3);
    }
  }
  sqlite3_free(piVar3);
  *param_4 = 0;
  uVar4 = (ulong)uVar2;
LAB_00414d99:
  *param_3 = lVar5;
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar4;
}

