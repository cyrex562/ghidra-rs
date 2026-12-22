
int sqlite3BtreeTableMoveto(char *param_1,long param_2,byte param_3,undefined4 *param_4)

{
  char cVar1;
  ushort uVar2;
  ushort uVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  int iVar8;
  undefined4 uVar9;
  ulong uVar10;
  char *pcVar12;
  char *pcVar11;
  ulong uVar13;
  undefined2 uVar14;
  uint uVar15;
  long in_FS_OFFSET;
  long local_48;
  
  lVar4 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*param_1 != '\0') || ((param_1[1] & 2U) == 0)) goto LAB_00454e60;
  lVar5 = *(long *)(param_1 + 0x30);
  if (lVar5 == param_2) {
    *param_4 = 0;
  }
  else {
    if (lVar5 < param_2) {
      if ((param_1[1] & 8U) == 0) {
        if (lVar5 + 1 == param_2) {
          *param_4 = 0;
          iVar8 = sqlite3BtreeNext(param_1,0);
          if (iVar8 == 0) {
            getCellInfo(param_1);
            if (*(long *)(param_1 + 0x30) == param_2) goto LAB_0045503f;
          }
          else if (iVar8 != 0x65) goto LAB_00454f89;
        }
        goto LAB_00454e60;
      }
    }
    else {
LAB_00454e60:
      iVar8 = moveToRoot(param_1);
      if (iVar8 == 0) {
LAB_00454e9d:
        lVar5 = *(long *)(param_1 + 0x88);
        uVar2 = *(ushort *)(lVar5 + 0x18);
        lVar6 = *(long *)(lVar5 + 0x68);
        uVar13 = (ulong)*(ushort *)(lVar5 + 0x1a);
        lVar7 = *(long *)(lVar5 + 0x60);
        iVar8 = uVar2 - 1;
        uVar15 = iVar8 >> ((param_3 ^ 1) & 0x1f);
        *(short *)(param_1 + 0x56) = (short)uVar15;
        cVar1 = *(char *)(lVar5 + 2);
        uVar10 = 0;
        do {
          uVar3 = *(ushort *)(lVar7 + (int)(uVar15 * 2));
          pcVar12 = (char *)((ulong)((uint)(ushort)(uVar3 << 8 | uVar3 >> 8) & (uint)uVar13) + lVar6
                            );
          if (cVar1 != '\0') {
            while (pcVar11 = pcVar12 + 1, *pcVar12 < '\0') {
              pcVar12 = pcVar11;
              if (*(char **)(lVar5 + 0x58) <= pcVar11) {
                iVar8 = 0xb;
                sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x115de,
                            "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
                goto LAB_00454f89;
              }
            }
          }
          sqlite3GetVarint();
          uVar14 = (undefined2)uVar15;
          if (local_48 < param_2) {
            uVar10 = (ulong)(uVar15 + 1);
            if (iVar8 < (int)(uVar15 + 1)) goto LAB_00455098;
          }
          else {
            if (local_48 <= param_2) {
              uVar10 = (ulong)uVar15;
              *(undefined2 *)(param_1 + 0x56) = uVar14;
              if (*(char *)(lVar5 + 8) == '\0') goto LAB_00454fe8;
              iVar8 = 0;
              *(long *)(param_1 + 0x30) = local_48;
              param_1[1] = param_1[1] | 2;
              param_1[0x46] = '\0';
              param_1[0x47] = '\0';
              *param_4 = 0;
              goto LAB_00454f89;
            }
            iVar8 = uVar15 - 1;
            if (iVar8 < (int)uVar10) {
              uVar10 = uVar10 & 0xffffffff;
              uVar9 = 1;
              goto LAB_00454fdb;
            }
          }
          uVar15 = (int)uVar10 + iVar8 >> 1;
        } while( true );
      }
      if (iVar8 != 0x10) goto LAB_00454f89;
    }
    *param_4 = 0xffffffff;
  }
LAB_0045503f:
  iVar8 = 0;
LAB_00454f89:
  if (lVar4 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar8;
LAB_00455098:
  uVar9 = 0xffffffff;
LAB_00454fdb:
  uVar15 = (uint)uVar10;
  if (*(char *)(lVar5 + 8) != '\0') {
    iVar8 = 0;
    *(undefined2 *)(param_1 + 0x56) = uVar14;
    *param_4 = uVar9;
    goto LAB_00455029;
  }
LAB_00454fe8:
  if ((int)uVar15 < (int)(uint)uVar2) {
    uVar2 = *(ushort *)(lVar7 + (int)(uVar15 * 2));
    uVar15 = *(uint *)(*(long *)(lVar5 + 0x50) +
                      (ulong)((uint)(ushort)(uVar2 << 8 | uVar2 >> 8) & (uint)uVar13));
  }
  else {
    uVar15 = *(uint *)(*(long *)(lVar5 + 0x50) + 8 + (ulong)*(byte *)(lVar5 + 9));
  }
  *(short *)(param_1 + 0x56) = (short)uVar10;
  iVar8 = moveToChild(param_1,uVar15 >> 0x18 | (uVar15 & 0xff0000) >> 8 | (uVar15 & 0xff00) << 8 |
                              uVar15 << 0x18);
  if (iVar8 != 0) goto LAB_00455029;
  goto LAB_00454e9d;
LAB_00455029:
  param_1[0x46] = '\0';
  param_1[0x47] = '\0';
  goto LAB_00454f89;
}

