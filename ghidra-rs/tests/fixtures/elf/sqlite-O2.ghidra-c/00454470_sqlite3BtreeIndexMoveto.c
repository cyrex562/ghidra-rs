
int sqlite3BtreeIndexMoveto(long param_1,long *param_2,int *param_3)

{
  byte bVar1;
  long lVar2;
  ulong uVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  undefined1 uVar8;
  undefined8 uVar9;
  undefined2 uVar10;
  int iVar11;
  undefined1 uVar12;
  uint uVar13;
  byte *pbVar14;
  ushort uVar15;
  int iVar16;
  code *local_60;
  
  lVar2 = *param_2;
  if (*(ushort *)(lVar2 + 8) < 0xe) {
    if (**(byte **)(lVar2 + 0x18) == 0) {
      uVar12 = 0xff;
      uVar8 = 1;
    }
    else {
      if ((**(byte **)(lVar2 + 0x18) & 2) != 0) goto LAB_004544e0;
      uVar12 = 1;
      uVar8 = 0xff;
    }
    uVar15 = *(ushort *)(param_2[1] + 8);
    *(undefined1 *)((long)param_2 + 0x15) = uVar8;
    *(undefined1 *)((long)param_2 + 0x14) = uVar12;
    local_60 = vdbeRecordCompareInt;
    if ((uVar15 & 4) != 0) goto LAB_004544ec;
    if (((uVar15 & 0x39) == 0) && (*(long *)(lVar2 + 0x20) == 0)) {
      local_60 = vdbeRecordCompareString;
      goto LAB_004544ec;
    }
  }
LAB_004544e0:
  local_60 = sqlite3VdbeRecordCompare;
LAB_004544ec:
  *(undefined1 *)((long)param_2 + 0x13) = 0;
  iVar4 = moveToRoot(param_1);
  if (iVar4 != 0) {
    if (iVar4 == 0x10) {
      *param_3 = -1;
      iVar4 = 0;
    }
    return iVar4;
  }
LAB_0045451d:
  lVar2 = *(long *)(param_1 + 0x88);
  iVar16 = 0;
  iVar4 = *(ushort *)(lVar2 + 0x18) - 1;
  iVar11 = iVar4 >> 1;
  *(short *)(param_1 + 0x56) = (short)iVar11;
  do {
    uVar15 = *(ushort *)(*(long *)(lVar2 + 0x60) + (long)(iVar11 * 2));
    pbVar14 = (byte *)((ulong)(*(ushort *)(lVar2 + 0x1a) & (uVar15 << 8 | uVar15 >> 8)) +
                      *(long *)(lVar2 + 0x68));
    bVar1 = *pbVar14;
    uVar10 = (undefined2)iVar11;
    if (*(byte *)(lVar2 + 0xb) < bVar1) {
      if ((-1 < (char)pbVar14[1]) &&
         (uVar15 = (bVar1 & 0x7f) * 0x80 + (ushort)pbVar14[1], uVar15 <= *(ushort *)(lVar2 + 0xe)))
      {
        iVar5 = (*local_60)(uVar15,pbVar14 + 2,param_2);
        if (iVar5 < 0) goto LAB_004545d0;
        goto LAB_00454554;
      }
      (**(code **)(lVar2 + 0x80))(lVar2,(long)pbVar14 - (ulong)*(byte *)(lVar2 + 10),param_1 + 0x30)
      ;
      uVar3 = *(ulong *)(param_1 + 0x30);
      iVar5 = (int)uVar3;
      if ((iVar5 < 2) ||
         (*(uint *)(*(long *)(param_1 + 0x20) + 0x40) <
          (uint)((uVar3 & 0xffffffff) / (ulong)*(uint *)(*(long *)(param_1 + 0x20) + 0x38)))) {
        uVar9 = 0x11694;
LAB_0045478f:
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",uVar9,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        iVar6 = 0xb;
      }
      else {
        lVar7 = sqlite3Malloc((long)(iVar5 + 0x12));
        if (lVar7 == 0) {
          iVar6 = 7;
        }
        else {
          *(undefined2 *)(param_1 + 0x56) = uVar10;
          iVar6 = accessPayload(param_1,0,uVar3 & 0xffffffff,lVar7,0);
          *(undefined2 *)(lVar7 + 0x10 + (long)iVar5) = 0;
          *(undefined1 (*) [16])(lVar7 + iVar5) = (undefined1  [16])0x0;
          *(byte *)(param_1 + 1) = *(byte *)(param_1 + 1) & 0xfb;
          if (iVar6 == 0) {
            iVar5 = sqlite3VdbeRecordCompareWithSkip(uVar3 & 0xffffffff,lVar7,param_2,0);
            sqlite3_free(lVar7);
            goto LAB_0045454f;
          }
          sqlite3_free(lVar7);
        }
      }
      goto LAB_004547ae;
    }
    iVar5 = (*local_60)(bVar1,pbVar14 + 1,param_2);
LAB_0045454f:
    if (iVar5 < 0) {
LAB_004545d0:
      iVar16 = iVar11 + 1;
      if (iVar4 < iVar16) break;
    }
    else {
LAB_00454554:
      if (iVar5 == 0) {
        iVar6 = 0;
        *param_3 = 0;
        *(undefined2 *)(param_1 + 0x56) = uVar10;
        if (*(char *)((long)param_2 + 0x13) != '\0') {
          uVar9 = 0x116b4;
          goto LAB_0045478f;
        }
        goto LAB_004547ae;
      }
      iVar4 = iVar11 + -1;
      if (iVar4 < iVar16) break;
    }
    iVar11 = iVar16 + iVar4 >> 1;
  } while( true );
  if (*(char *)(lVar2 + 8) != '\0') {
    iVar6 = 0;
    *(undefined2 *)(param_1 + 0x56) = uVar10;
    *param_3 = iVar5;
    goto LAB_004547ae;
  }
  if (iVar16 < (int)(uint)*(ushort *)(lVar2 + 0x18)) {
    uVar15 = *(ushort *)(*(long *)(lVar2 + 0x60) + (long)(iVar16 * 2));
    uVar13 = *(uint *)(*(long *)(lVar2 + 0x50) +
                      (ulong)((uVar15 << 8 | uVar15 >> 8) & *(ushort *)(lVar2 + 0x1a)));
  }
  else {
    uVar13 = *(uint *)(*(long *)(lVar2 + 0x50) + 8 + (ulong)*(byte *)(lVar2 + 9));
  }
  *(short *)(param_1 + 0x56) = (short)iVar16;
  iVar6 = moveToChild(param_1,uVar13 >> 0x18 | (uVar13 & 0xff0000) >> 8 | (uVar13 & 0xff00) << 8 |
                              uVar13 << 0x18);
  if (iVar6 != 0) {
LAB_004547ae:
    *(undefined2 *)(param_1 + 0x46) = 0;
    return iVar6;
  }
  goto LAB_0045451d;
}

