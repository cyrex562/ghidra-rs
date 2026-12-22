
int whereLoopAddVirtual(long *param_1,ulong param_2,ulong param_3)

{
  int *piVar1;
  char cVar2;
  ushort uVar3;
  int iVar4;
  ulong *puVar5;
  long lVar6;
  undefined8 *puVar7;
  byte *pbVar8;
  undefined8 uVar9;
  ulong uVar10;
  char *pcVar11;
  bool bVar12;
  int iVar13;
  long lVar14;
  byte *pbVar15;
  int *piVar16;
  long *plVar17;
  int *piVar18;
  int *piVar19;
  long lVar20;
  uint uVar21;
  int iVar22;
  ulong uVar23;
  long lVar24;
  long lVar25;
  ulong uVar26;
  int iVar27;
  ushort uVar28;
  ulong uVar29;
  ulong uVar30;
  int iVar31;
  long lVar32;
  long in_FS_OFFSET;
  bool bVar33;
  ulong local_80;
  ushort local_78;
  int local_44;
  long local_40;
  
  puVar5 = (ulong *)param_1[3];
  lVar6 = param_1[1];
  puVar7 = *(undefined8 **)*param_1;
  lVar20 = ((undefined8 *)*param_1)[1];
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pbVar8 = (byte *)param_1[2];
  uVar21 = (uint)(byte)puVar5[2];
  if (*(int *)(lVar6 + 0x14) < 1) {
    lVar14 = 0x70;
    lVar25 = 0;
  }
  else {
    lVar14 = *(long *)(lVar6 + 0x20);
    iVar27 = 0;
    lVar25 = (long)*(int *)(lVar6 + 0x14) * 0x38 + lVar14;
    do {
      if (((*(int *)(lVar14 + 0x1c) == *(int *)(lVar20 + 0x48 + (long)(int)uVar21 * 0x70)) &&
          ((param_3 & *(ulong *)(lVar14 + 0x28)) == 0)) &&
         ((*(ushort *)(lVar14 + 0x14) & 0xf7ff) != 0)) {
        iVar27 = iVar27 + (uint)((*(ushort *)(lVar14 + 0x12) & 0x80) == 0);
      }
      lVar14 = lVar14 + 0x38;
    } while (lVar14 != lVar25);
    lVar25 = (long)iVar27;
    lVar14 = lVar25 * 0x14 + 0x70;
  }
  if (pbVar8 == (byte *)0x0) {
LAB_00436f7f:
    lVar32 = 0;
    lVar24 = 0;
  }
  else {
    iVar27 = *(int *)pbVar8;
    lVar24 = (long)iVar27;
    if (iVar27 < 1) {
      iVar31 = 0;
LAB_00436f77:
      if (iVar27 != iVar31) goto LAB_00436f7f;
    }
    else {
      pbVar15 = pbVar8 + 8;
      iVar31 = 0;
      do {
        if (((**(char **)pbVar15 != -0x5a) ||
            (*(int *)(*(char **)pbVar15 + 0x2c) !=
             *(int *)((long)(int)uVar21 * 0x70 + lVar20 + 0x48))) || ((pbVar15[0x10] & 2) != 0))
        goto LAB_00436f77;
        iVar31 = iVar31 + 1;
        pbVar15 = pbVar15 + 0x18;
      } while (iVar27 != iVar31);
    }
    lVar32 = (long)iVar27 * 8;
    lVar14 = lVar14 + lVar32;
  }
  piVar16 = (int *)sqlite3DbMallocZero(*puVar7,lVar14);
  if (piVar16 == (int *)0x0) {
    sqlite3ErrorMsg(puVar7,"out of memory");
  }
  else {
    piVar19 = piVar16 + 0x1c;
    piVar16[4] = (int)lVar24;
    piVar1 = piVar19 + lVar25 * 3;
    *(int **)(piVar16 + 2) = piVar19;
    *(int **)(piVar16 + 6) = piVar1;
    *(long *)(piVar16 + 0x18) = lVar6;
    *(undefined8 **)(piVar16 + 0x1a) = puVar7;
    iVar27 = *(int *)(lVar6 + 0x14);
    *(long *)(piVar16 + 8) = lVar32 + (long)piVar1;
    if (iVar27 < 1) {
      iVar31 = 0;
      local_78 = 0;
    }
    else {
      plVar17 = *(long **)(lVar6 + 0x20);
      local_78 = 0;
      iVar31 = 0;
      lVar20 = lVar20 + (long)(int)uVar21 * 0x70;
      iVar22 = 0;
      iVar13 = *(int *)(lVar20 + 0x48);
      do {
        if (((*(int *)((long)plVar17 + 0x1c) == iVar13) && ((param_3 & plVar17[5]) == 0)) &&
           (((uVar3 = *(ushort *)((long)plVar17 + 0x14), (uVar3 & 0xf7ff) != 0 &&
             ((*(byte *)((long)plVar17 + 0x12) & 0x80) == 0)) &&
            (((*(byte *)(lVar20 + 0x44) & 8) == 0 || ((*(byte *)(*plVar17 + 4) & 1) != 0)))))) {
          piVar18 = piVar19 + (long)iVar31 * 3;
          lVar14 = plVar17[4];
          piVar18[2] = iVar22;
          *piVar18 = (int)lVar14;
          uVar28 = uVar3 & 0x1fff;
          if (uVar28 == 1) {
            *(undefined1 *)(piVar18 + 1) = 2;
          }
          else if (uVar28 == 0x40) {
            *(undefined1 *)(piVar18 + 1) = *(undefined1 *)((long)plVar17 + 0x17);
          }
          else if ((uVar3 & 0x180) == 0) {
            *(char *)(piVar18 + 1) = (char)uVar28;
            if ((uVar3 & 0x3c) != 0) {
              pcVar11 = *(char **)(*plVar17 + 0x18);
              cVar2 = *pcVar11;
              if (cVar2 == -0x51) {
                cVar2 = pcVar11[2];
              }
              if (cVar2 == -0x50) {
                iVar4 = **(int **)(pcVar11 + 0x20);
              }
              else {
                if (cVar2 != -0x77) goto LAB_004370d3;
                iVar4 = **(int **)(*(long *)(pcVar11 + 0x20) + 0x20);
              }
              if (1 < iVar4) {
                uVar3 = (ushort)(1 << ((byte)iVar31 & 0x1f)) | local_78;
                if (0xf < iVar31) {
                  uVar3 = local_78;
                }
                local_78 = uVar3;
                if (uVar28 == 0x10) {
                  *(undefined1 *)(piVar18 + 1) = 8;
                }
                else if (uVar28 == 4) {
                  *(undefined1 *)(piVar18 + 1) = 0x20;
                }
              }
            }
          }
          else {
            *(char *)(piVar18 + 1) = (uVar28 != 0x100) + 'G';
          }
LAB_004370d3:
          iVar31 = iVar31 + 1;
        }
        iVar22 = iVar22 + 1;
        plVar17 = plVar17 + 7;
      } while (iVar22 != iVar27);
    }
    *piVar16 = iVar31;
    if ((int)lVar24 != 0) {
      piVar19 = piVar1;
      do {
        piVar18 = piVar19 + 2;
        *piVar19 = (int)*(short *)(*(long *)(pbVar8 + 8) + 0x30);
        *(byte *)(piVar19 + 1) = pbVar8[0x18] & 1;
        piVar19 = piVar18;
        pbVar8 = pbVar8 + 0x18;
      } while (piVar18 != piVar1 + lVar24 * 2);
    }
    *(undefined1 *)((long)puVar5 + 0x1c) = 0;
    *(undefined2 *)((long)puVar5 + 0x12) = 0;
    *(undefined4 *)(puVar5 + 5) = 0x400;
    uVar9 = *puVar7;
    *(undefined2 *)((long)puVar5 + 0x2c) = 0;
    iVar27 = whereLoopResize(uVar9,puVar5,iVar31);
    if (iVar27 == 0) {
      iVar13 = whereLoopAddVirtualOne
                         (param_1,param_2,0xffffffffffffffff,0,piVar16,local_78,&local_44);
      iVar27 = iVar13;
      if (iVar13 == 0) {
        uVar23 = ~param_2;
        uVar10 = *puVar5;
        if ((uVar23 & uVar10) == 0) {
          if (local_44 != 0) goto LAB_004371f6;
        }
        else {
          if (local_44 == 0) {
            local_80 = 0;
            bVar33 = false;
          }
          else {
LAB_004371f6:
            iVar27 = whereLoopAddVirtualOne(param_1,param_2,0xffffffffffffffff,1,piVar16,local_78);
            if (iVar27 != 0) goto LAB_00437370;
            local_80 = uVar23 & *puVar5;
            bVar33 = local_80 == 0;
          }
          bVar12 = bVar33;
          if (iVar31 != 0) {
            lVar20 = *(long *)(piVar16 + 2);
            lVar14 = *(long *)(lVar6 + 0x20);
            uVar26 = 0;
            while( true ) {
              piVar19 = (int *)(lVar20 + 8);
              uVar30 = 0xffffffffffffffff;
              piVar1 = piVar19 + (long)iVar31 * 3;
              do {
                uVar29 = *(ulong *)(lVar14 + 0x28 + (long)*piVar19 * 0x38) & uVar23;
                if ((uVar29 < uVar30) && (uVar26 < uVar29)) {
                  uVar30 = uVar29;
                }
                piVar19 = piVar19 + 3;
              } while (piVar1 != piVar19);
              if (uVar30 == 0xffffffffffffffff) break;
              if ((uVar30 != (uVar23 & uVar10)) && (uVar30 != local_80)) {
                iVar27 = whereLoopAddVirtualOne
                                   (param_1,param_2,uVar30 | param_2,0,piVar16,local_78,&local_44);
                if (*puVar5 == param_2) {
                  bVar33 = true;
                  bVar12 = (bool)(bVar12 | local_44 == 0);
                }
                if (iVar27 != 0) goto LAB_00437370;
                lVar20 = *(long *)(piVar16 + 2);
                lVar14 = *(long *)(lVar6 + 0x20);
              }
              uVar26 = uVar30;
            }
          }
          iVar27 = iVar13;
          if (((bVar33) ||
              (iVar27 = whereLoopAddVirtualOne(param_1,param_2,param_2,0,piVar16,local_78,&local_44)
              , local_44 != 0)) && (!bVar12 && iVar27 == 0)) {
            iVar27 = whereLoopAddVirtualOne(param_1,param_2,param_2,1,piVar16,local_78);
          }
        }
      }
LAB_00437370:
      if (piVar16[0xe] != 0) {
        sqlite3_free(*(undefined8 *)(piVar16 + 0xc));
      }
      sqlite3DbFreeNN(*puVar7,piVar16);
      goto LAB_00437392;
    }
    sqlite3DbFreeNN(*puVar7,piVar16);
  }
  iVar27 = 7;
LAB_00437392:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar27;
}

