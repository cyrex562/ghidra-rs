
int checkTreePage(undefined8 *param_1,uint param_2,long *param_3,long param_4)

{
  bool bVar1;
  long lVar2;
  uint uVar3;
  uint uVar4;
  undefined1 uVar5;
  undefined1 uVar6;
  undefined1 uVar7;
  undefined1 uVar8;
  byte bVar9;
  byte bVar10;
  ushort uVar11;
  uint uVar12;
  bool bVar13;
  bool bVar14;
  int iVar15;
  int iVar16;
  uint uVar17;
  long lVar18;
  char *pcVar19;
  undefined1 uVar20;
  long lVar21;
  undefined8 uVar22;
  uint uVar23;
  ushort *puVar24;
  ulong uVar25;
  uint *puVar26;
  uint uVar27;
  undefined1 *puVar28;
  undefined8 uVar29;
  uint *puVar30;
  uint uVar31;
  long *plVar32;
  uint uVar33;
  undefined8 uVar34;
  int local_b8;
  long local_88 [2];
  uint local_78;
  ushort local_74;
  ushort local_72;
  long local_68;
  
  if (param_2 == 0) {
    return 0;
  }
  local_68 = param_4;
  if (*(uint *)(param_1 + 3) <= param_2 - 1) {
    pcVar19 = "invalid page number %d";
LAB_0107f0f0:
    checkAppendMsg(param_1,pcVar19,param_2);
    return 0;
  }
  uVar23 = 1 << (ulong)(param_2 & 7);
  bVar10 = *(byte *)(param_1[2] + (ulong)(param_2 >> 3));
  if ((uVar23 & bVar10) != 0) {
    pcVar19 = "2nd reference to page %d";
    goto LAB_0107f0f0;
  }
  plVar32 = (long *)*param_1;
  uVar29 = param_1[5];
  uVar34 = param_1[6];
  uVar3 = *(uint *)(plVar32 + 7);
  if (*(int *)(param_1[0xc] + 400) != 0) {
    return 0;
  }
  *(byte *)(param_1[2] + (ulong)(param_2 >> 3)) = bVar10 | (byte)uVar23;
  *(uint *)(param_1 + 6) = param_2;
  param_1[5] = "Page %u: ";
  iVar15 = (**(code **)(*plVar32 + 0x108))(*plVar32,param_2,local_88,0);
  if (iVar15 != 0) {
    checkAppendMsg(param_1,"unable to get the page. error code=%d",iVar15);
    local_b8 = -1;
    goto LAB_0107f26c;
  }
  puVar28 = *(undefined1 **)(local_88[0] + 0x10);
  if (param_2 != *(uint *)(puVar28 + 4)) {
    uVar22 = *(undefined8 *)(local_88[0] + 8);
    *(long *)(puVar28 + 0x70) = local_88[0];
    *(uint *)(puVar28 + 4) = param_2;
    uVar20 = 100;
    if (param_2 != 1) {
      uVar20 = 0;
    }
    *(long **)(puVar28 + 0x48) = plVar32;
    *(undefined8 *)(puVar28 + 0x50) = uVar22;
    puVar28[9] = uVar20;
  }
  uVar20 = *puVar28;
  *puVar28 = 0;
  iVar15 = btreeInitPage(puVar28);
  if (iVar15 == 0) {
    iVar15 = btreeComputeFreeSpace(puVar28);
    if (iVar15 != 0) {
      pcVar19 = "free space corruption";
      goto LAB_0107f208;
    }
    lVar21 = *(long *)(puVar28 + 0x50);
    bVar10 = puVar28[9];
    param_1[5] = "On tree page %u cell %d: ";
    lVar18 = lVar21 + (ulong)bVar10;
    uVar5 = *(undefined1 *)(lVar18 + 5);
    uVar6 = *(undefined1 *)(lVar18 + 6);
    uVar7 = *(undefined1 *)(lVar18 + 4);
    uVar8 = *(undefined1 *)(lVar18 + 3);
    bVar9 = puVar28[8];
    uVar23 = (uint)CONCAT11(uVar8,uVar7);
    if ((ulong)bVar9 == 0) {
      uVar33 = (*(uint *)(lVar18 + 8) & 0xff00ff00) >> 8 | (*(uint *)(lVar18 + 8) & 0xff00ff) << 8;
      uVar33 = uVar33 >> 0x10 | uVar33 << 0x10;
      if (*(char *)((long)plVar32 + 0x21) != '\0') {
        param_1[5] = "On page %u at right child: ";
        checkPtrmap(param_1,uVar33,5,param_2);
      }
      local_b8 = checkTreePage(param_1,uVar33,&local_68,param_4);
      puVar30 = (uint *)0x0;
      bVar14 = false;
    }
    else {
      puVar30 = (uint *)param_1[0xb];
      bVar14 = true;
      local_b8 = -1;
      *puVar30 = 0;
    }
    lVar2 = (ulong)bVar10 + (ulong)bVar9 * -4 + 0xc;
    uVar33 = CONCAT11(uVar5,uVar6) - 1 & 0xffff;
    if (uVar23 == 0) {
      *param_3 = local_68;
      param_1[5] = 0;
LAB_0107f630:
      if (0 < *(int *)((long)param_1 + 0x1c)) {
        if (puVar28[8] == '\0') {
          puVar30 = (uint *)param_1[0xb];
          *puVar30 = 0;
          if (uVar23 != 0) {
            uVar25 = (ulong)CONCAT11(uVar8,uVar7);
            do {
              uVar11 = *(ushort *)(lVar21 + lVar2 + (uVar25 - 1) * 2);
              uVar31 = (uint)(uVar11 >> 8) | (uVar11 & 0xff00ff) << 8;
              uVar17 = (**(code **)(puVar28 + 0x78))(puVar28,lVar21 + (ulong)uVar31);
              uVar23 = *puVar30 + 1;
              *puVar30 = uVar23;
              puVar30[uVar23] = (uVar31 + (uVar17 & 0xffff)) - 1 | uVar31 << 0x10;
              while (uVar31 = uVar23 >> 1, uVar31 != 0) {
                uVar17 = puVar30[uVar31];
                if (uVar17 <= puVar30[uVar23]) break;
                puVar30[uVar31] = puVar30[uVar23];
                puVar30[uVar23] = uVar17;
                uVar23 = uVar31;
              }
              bVar14 = 1 < (long)uVar25;
              uVar25 = uVar25 - 1;
            } while (bVar14);
          }
        }
        uVar11 = *(ushort *)(lVar18 + 1);
        while (uVar23 = (uint)(uVar11 >> 8) | (uVar11 & 0xff00ff) << 8, uVar23 != 0) {
          uVar11 = ((ushort *)(lVar21 + (ulong)uVar23))[1];
          uVar31 = *puVar30 + 1;
          *puVar30 = uVar31;
          puVar30[uVar31] =
               (uVar23 + ((uint)(uVar11 >> 8) | (uVar11 & 0xff00ff) << 8)) - 1 | uVar23 << 0x10;
          while (uVar17 = uVar31 >> 1, uVar17 != 0) {
            uVar4 = puVar30[uVar17];
            if (uVar4 <= puVar30[uVar31]) break;
            puVar30[uVar17] = puVar30[uVar31];
            puVar30[uVar31] = uVar4;
            uVar31 = uVar17;
          }
          uVar11 = *(ushort *)(lVar21 + (ulong)uVar23);
        }
        uVar23 = *puVar30;
        if (uVar23 == 0) {
          iVar15 = 0;
        }
        else {
          iVar15 = 0;
          uVar31 = uVar33;
          do {
            uVar33 = puVar30[1];
            bVar14 = 2 < uVar23;
            puVar30[1] = puVar30[uVar23];
            puVar30[uVar23] = 0xffffffff;
            uVar23 = uVar23 - 1;
            *puVar30 = uVar23;
            if (bVar14) {
              uVar4 = puVar30[1];
              uVar17 = 2;
              if (puVar30[3] < puVar30[2]) {
                uVar17 = 3;
              }
              puVar26 = puVar30 + uVar17;
              uVar27 = *puVar26;
              if (uVar27 <= uVar4) {
                uVar25 = 1;
                do {
                  puVar30[uVar25] = uVar27;
                  *puVar26 = uVar4;
                  uVar12 = uVar17 * 2;
                  uVar23 = *puVar30;
                  if (uVar23 < uVar12) break;
                  uVar25 = (ulong)uVar17;
                  if (puVar30[uVar12 | 1] < puVar30[uVar12]) {
                    uVar12 = uVar12 + 1;
                  }
                  puVar26 = puVar30 + uVar12;
                  uVar27 = *puVar26;
                  uVar17 = uVar12;
                } while (uVar27 <= uVar4);
              }
            }
            uVar17 = uVar33 >> 0x10;
            if (uVar17 <= (uVar31 & 0xffff)) {
              checkAppendMsg(param_1,"Multiple uses for byte %u of page %u",uVar17,param_2);
              uVar33 = uVar31;
              if (*puVar30 != 0) goto LAB_0107f214;
              break;
            }
            iVar15 = iVar15 + ~(uVar31 & 0xffff) + uVar17;
            uVar31 = uVar33;
          } while (uVar23 != 0);
        }
        uVar23 = uVar3 + iVar15 + (~uVar33 | 0xffff0000);
        if (uVar23 != *(byte *)(lVar18 + 7)) {
          checkAppendMsg(param_1,"Fragmentation of %d bytes reported as %d on page %u",uVar23,
                         *(byte *)(lVar18 + 7),param_2);
        }
      }
    }
    else {
      uVar31 = uVar3 - 4;
      bVar13 = true;
      puVar24 = (ushort *)(lVar21 + (int)((int)lVar2 + (uVar23 - 1) * 2));
      iVar15 = uVar23 - 1;
      do {
        if (*(int *)((long)param_1 + 0x1c) == 0) break;
        *(int *)((long)param_1 + 0x34) = iVar15;
        uVar17 = (uint)(*puVar24 >> 8) | (*puVar24 & 0xff00ff) << 8;
        if ((uVar33 < uVar17) && (uVar17 <= uVar31)) {
          puVar26 = (uint *)(lVar21 + (ulong)uVar17);
          (**(code **)(puVar28 + 0x80))(puVar28,puVar26,local_88);
          if (uVar3 < uVar17 + local_72) {
            checkAppendMsg(param_1,"Extends off end of page");
            goto LAB_0107f3b4;
          }
          if (puVar28[1] != '\0') {
            if (bVar14) {
              if (local_68 < local_88[0]) goto LAB_0107f464;
            }
            else if (local_68 <= local_88[0]) {
LAB_0107f464:
              checkAppendMsg(param_1,"Rowid %lld out of order");
            }
            bVar14 = false;
            local_68 = local_88[0];
          }
          uVar11 = local_74;
          uVar4 = local_78;
          if (local_74 < local_78) {
            uVar27 = *(uint *)((long)puVar26 + ((ulong)local_72 - 4));
            uVar27 = (uVar27 & 0xff00ff00) >> 8 | (uVar27 & 0xff00ff) << 8;
            uVar27 = uVar27 >> 0x10 | uVar27 << 0x10;
            if (*(char *)((long)plVar32 + 0x21) != '\0') {
              checkPtrmap(param_1,uVar27,3,param_2);
            }
            uVar12 = 0;
            if (uVar31 != 0) {
              uVar12 = (((uVar3 - 5) + uVar4) - (uint)uVar11) / uVar31;
            }
            checkList(param_1,0,uVar27,uVar12);
          }
          if (puVar28[8] == '\0') {
            uVar17 = (*puVar26 & 0xff00ff00) >> 8 | (*puVar26 & 0xff00ff) << 8;
            uVar17 = uVar17 >> 0x10 | uVar17 << 0x10;
            if (*(char *)((long)plVar32 + 0x21) != '\0') {
              checkPtrmap(param_1,uVar17,5,param_2);
            }
            iVar16 = checkTreePage(param_1,uVar17,&local_68,local_68);
            if (iVar16 == local_b8) {
            }
            else {
              checkAppendMsg(param_1,"Child page depth differs");
              local_b8 = iVar16;
            }
            bVar14 = false;
          }
          else {
            uVar4 = *puVar30 + 1;
            *puVar30 = uVar4;
            puVar30[uVar4] = (uVar17 + local_72) - 1 | uVar17 << 0x10;
            while (uVar17 = uVar4 >> 1, uVar17 != 0) {
              uVar27 = puVar30[uVar17];
              if (uVar27 <= puVar30[uVar4]) break;
              puVar30[uVar17] = puVar30[uVar4];
              puVar30[uVar4] = uVar27;
              uVar4 = uVar17;
            }
          }
        }
        else {
          checkAppendMsg(param_1,"Offset %d out of range %d..%d",uVar17,uVar33 + 1,uVar3 - 4);
LAB_0107f3b4:
          bVar13 = false;
        }
        bVar1 = 0 < iVar15;
        puVar24 = puVar24 + -1;
        iVar15 = iVar15 + -1;
      } while (bVar1);
      *param_3 = local_68;
      param_1[5] = 0;
      if (bVar13) goto LAB_0107f630;
      *puVar28 = uVar20;
    }
  }
  else {
    pcVar19 = "btreeInitPage() returns error code %d";
LAB_0107f208:
    checkAppendMsg(param_1,pcVar19,iVar15);
    local_b8 = -1;
  }
LAB_0107f214:
  lVar18 = *(long *)(puVar28 + 0x70);
  if ((*(ushort *)(lVar18 + 0x34) >> 5 & 1) == 0) {
    sqlite3PcacheRelease();
  }
  else {
    lVar21 = *(long *)(lVar18 + 0x28);
    *(int *)(lVar21 + 0x98) = *(int *)(lVar21 + 0x98) + -1;
    *(undefined8 *)(lVar18 + 0x20) = *(undefined8 *)(lVar21 + 0xa8);
    *(long *)(lVar21 + 0xa8) = lVar18;
    (**(code **)(**(long **)(lVar21 + 0x48) + 0x90))
              (*(long **)(lVar21 + 0x48),
               *(long *)(lVar21 + 0xc0) * (ulong)(*(int *)(lVar18 + 0x30) - 1),
               *(undefined8 *)(lVar18 + 8));
  }
LAB_0107f26c:
  param_1[5] = uVar29;
  param_1[6] = uVar34;
  return local_b8 + 1;
}

