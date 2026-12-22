
int setChildPtrmaps(char *param_1)

{
  undefined4 uVar1;
  uint uVar2;
  undefined8 uVar3;
  long lVar4;
  int iVar5;
  uint *puVar6;
  long lVar7;
  long in_FS_OFFSET;
  int local_44;
  long local_40;
  
  uVar3 = *(undefined8 *)(param_1 + 0x48);
  uVar1 = *(undefined4 *)(param_1 + 4);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*param_1 == '\0') {
    local_44 = btreeInitPage(param_1);
    iVar5 = 0xb;
    if (local_44 != 0) goto LAB_0045676b;
  }
  else {
    local_44 = 0;
  }
  if (*(ushort *)(param_1 + 0x18) != 0) {
    lVar4 = (ulong)*(ushort *)(param_1 + 0x18) * 2;
    lVar7 = 0;
    do {
      while( true ) {
        puVar6 = (uint *)((ulong)((*(ushort *)(*(long *)(param_1 + 0x60) + lVar7) << 8 |
                                  *(ushort *)(*(long *)(param_1 + 0x60) + lVar7) >> 8) &
                                 *(ushort *)(param_1 + 0x1a)) + *(long *)(param_1 + 0x50));
        ptrmapPutOvflPtr(param_1,param_1,puVar6,&local_44);
        if (param_1[8] != '\0') break;
        uVar2 = *puVar6;
        lVar7 = lVar7 + 2;
        ptrmapPut(uVar3,uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 |
                        uVar2 << 0x18,5,uVar1,&local_44);
        if (lVar7 == lVar4) goto LAB_00456760;
      }
      lVar7 = lVar7 + 2;
    } while (lVar7 != lVar4);
  }
LAB_00456760:
  if (param_1[8] == '\0') {
    uVar2 = *(uint *)(*(long *)(param_1 + 0x50) + 8 + (ulong)(byte)param_1[9]);
    ptrmapPut(uVar3,uVar2 >> 0x18 | (uVar2 & 0xff0000) >> 8 | (uVar2 & 0xff00) << 8 | uVar2 << 0x18,
              5,uVar1,&local_44);
  }
  iVar5 = local_44;
LAB_0045676b:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar5;
}

