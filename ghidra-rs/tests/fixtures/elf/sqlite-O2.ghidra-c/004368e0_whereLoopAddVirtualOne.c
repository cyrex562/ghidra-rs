
uint whereLoopAddVirtualOne
               (long *param_1,ulong param_2,ulong param_3,ushort param_4,uint *param_5,uint param_6,
               undefined4 *param_7)

{
  double dVar1;
  int iVar2;
  ulong *puVar3;
  void *__s;
  long *plVar4;
  long lVar5;
  undefined8 uVar6;
  code *pcVar7;
  undefined1 uVar8;
  undefined2 uVar9;
  short sVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  long lVar14;
  long lVar15;
  void *pvVar16;
  long lVar17;
  undefined8 *puVar18;
  long lVar19;
  int iVar20;
  long lVar21;
  ulong uVar22;
  char *pcVar23;
  int iVar24;
  long *plVar25;
  
  puVar3 = (ulong *)param_1[3];
  lVar19 = param_1[1];
  uVar12 = *param_5;
  __s = *(void **)(param_5 + 8);
  plVar4 = *(long **)*param_1;
  lVar5 = ((undefined8 *)*param_1)[1];
  uVar22 = puVar3[2];
  *param_7 = 0;
  *puVar3 = param_2;
  if (0 < (int)uVar12) {
    lVar21 = *(long *)(param_5 + 2);
    lVar17 = *(long *)(lVar19 + 0x20);
    lVar15 = lVar21 + (long)(int)uVar12 * 0xc;
    do {
      while( true ) {
        *(undefined1 *)(lVar21 + 5) = 0;
        lVar14 = (long)*(int *)(lVar21 + 8) * 0x38 + lVar17;
        if (((*(ulong *)(lVar14 + 0x28) & ~param_3) != 0) ||
           ((param_4 & *(ushort *)(lVar14 + 0x14)) != 0)) break;
        *(undefined1 *)(lVar21 + 5) = 1;
        lVar21 = lVar21 + 0xc;
        if (lVar15 == lVar21) goto LAB_004369c0;
      }
      lVar21 = lVar21 + 0xc;
    } while (lVar15 != lVar21);
  }
LAB_004369c0:
  memset(__s,0,(long)(int)uVar12 * 8);
  param_5[0x13] = 0;
  param_5[0x14] = 0;
  param_5[0xf] = 0;
  param_5[0x10] = 0xa2879f2e;
  param_5[0x11] = 0x546d42ae;
  param_5[0x12] = 0x19;
  lVar21 = (long)(int)(uint)(byte)uVar22;
  param_5[0xc] = 0;
  param_5[0xd] = 0;
  lVar15 = lVar21 * 0x70 + lVar5;
  uVar6 = *(undefined8 *)(lVar15 + 0x60);
  lVar15 = *(long *)(lVar15 + 0x28);
  param_5[10] = 0;
  plVar25 = *(long **)(lVar15 + 0x50);
  *(undefined8 *)(param_5 + 0x16) = uVar6;
  while( true ) {
    if (plVar25 == (long *)0x0) {
                    /* WARNING: Does not return */
      pcVar7 = (code *)invalidInstructionException();
      (*pcVar7)();
    }
    if (*plVar4 == *plVar25) break;
    plVar25 = (long *)plVar25[5];
  }
  plVar25 = (long *)plVar25[2];
  uVar11 = (**(code **)(*plVar25 + 0x18))(plVar25);
  if ((uVar11 == 0) || (uVar11 == 0x13)) {
    sqlite3_free(plVar25[2]);
    uVar13 = 0;
    plVar25[2] = 0;
    if (uVar11 == 0) {
      if ((int)uVar12 < 1) {
        *(undefined2 *)((long)puVar3 + 0x1e) = 0;
        *(undefined2 *)((long)puVar3 + 0x2c) = 0;
      }
      else {
        pvVar16 = memset((void *)puVar3[7],0,(ulong)uVar12 << 3);
        uVar22 = 0;
        *(undefined2 *)((long)puVar3 + 0x1e) = 0;
        lVar15 = *(long *)(param_5 + 2);
        iVar24 = -1;
        do {
          iVar20 = *(int *)((long)__s + uVar22 * 8) + -1;
          if (-1 < iVar20) {
            iVar2 = *(int *)(lVar15 + 8);
            if (((((int)uVar12 <= iVar20) || (iVar2 < 0)) || (*(int *)(lVar19 + 0x14) <= iVar2)) ||
               ((*(long *)((long)pvVar16 + (long)iVar20 * 8) != 0 || (*(char *)(lVar15 + 5) == '\0')
                ))) {
              puVar18 = *(undefined8 **)(lVar5 + 0x28 + lVar21 * 0x70);
              goto LAB_00436c08;
            }
            lVar17 = (long)iVar2 * 0x38 + *(long *)(lVar19 + 0x20);
            *puVar3 = *puVar3 | *(ulong *)(lVar17 + 0x28);
            *(long *)((long)pvVar16 + (long)iVar20 * 8) = lVar17;
            if (iVar24 < iVar20) {
              iVar24 = iVar20;
            }
            if (((*(char *)((long)__s + uVar22 * 8 + 4) != '\0') && (uVar22 < 0x10)) &&
               (((param_6 & 0xffff) >> ((uint)uVar22 & 0x1f) & 1) == 0)) {
              *(ushort *)((long)puVar3 + 0x1e) =
                   *(ushort *)((long)puVar3 + 0x1e) | (ushort)(1 << ((byte)iVar20 & 0x1f));
            }
            if ((*(byte *)(lVar17 + 0x14) & 1) != 0) {
              param_5[0x14] = param_5[0x14] & 0xfffffffe;
              param_5[0xf] = 0;
              *param_7 = 1;
            }
          }
          uVar22 = uVar22 + 1;
          lVar15 = lVar15 + 0xc;
        } while (uVar22 != (long)(int)uVar12);
        *(short *)((long)puVar3 + 0x2c) = (short)iVar24 + 1;
        if (iVar24 != -1) {
          lVar19 = 0;
          do {
            if (*(long *)((long)pvVar16 + lVar19 * 8) == 0) {
              puVar18 = *(undefined8 **)(lVar5 + 0x28 + lVar21 * 0x70);
LAB_00436c08:
              sqlite3ErrorMsg(plVar4,"%s.xBestIndex malfunction",*puVar18);
              return 1;
            }
            lVar19 = lVar19 + 1;
          } while ((int)lVar19 <= iVar24);
        }
      }
      uVar12 = param_5[0xf];
      *(uint *)(puVar3 + 3) = param_5[10];
      *(char *)((long)puVar3 + 0x1c) = (char)param_5[0xe];
      param_5[0xe] = 0;
      puVar3[4] = *(ulong *)(param_5 + 0xc);
      uVar8 = 0;
      if (uVar12 != 0) {
        uVar8 = (undefined1)param_5[4];
      }
      dVar1 = *(double *)(param_5 + 0x10);
      *(undefined1 *)((long)puVar3 + 0x1d) = uVar8;
      *(undefined2 *)((long)puVar3 + 0x12) = 0;
      sVar10 = 0;
      if (1.0 < dVar1) {
        if (dVar1 <= 2000000000.0) {
          if (9.223372036854776e+18 <= dVar1) {
            uVar22 = (long)(dVar1 - 9.223372036854776e+18) ^ 0x8000000000000000;
          }
          else {
            uVar22 = (ulong)dVar1;
          }
          sVar10 = sqlite3LogEst(uVar22);
        }
        else {
          sVar10 = ((ushort)((ulong)dVar1 >> 0x34) * 5 + -0x13f6) * 2;
        }
      }
      *(short *)((long)puVar3 + 0x14) = sVar10;
      uVar9 = sqlite3LogEst(*(undefined8 *)(param_5 + 0x12),puVar3);
      *(undefined2 *)((long)puVar3 + 0x16) = uVar9;
      uVar12 = (uint)puVar3[5] & 0xffffefff;
      if ((param_5[0x14] & 1) != 0) {
        uVar12 = (uint)puVar3[5] | 0x1000;
      }
      *(uint *)(puVar3 + 5) = uVar12;
      uVar13 = whereLoopInsert(param_1);
      if (*(char *)((long)puVar3 + 0x1c) != '\0') {
        sqlite3_free(puVar3[4]);
        *(undefined1 *)((long)puVar3 + 0x1c) = 0;
      }
    }
  }
  else {
    uVar13 = uVar11;
    if (uVar11 == 7) {
      sqlite3OomFault(*plVar4);
      sqlite3_free(plVar25[2]);
      plVar25[2] = 0;
    }
    else {
      if (plVar25[2] == 0) {
        if (uVar11 == 0x65) {
          pcVar23 = "no more rows available";
        }
        else {
          pcVar23 = "abort due to ROLLBACK";
          if ((uVar11 != 0x204) && (pcVar23 = "another row available", uVar11 != 100)) {
            pcVar23 = "unknown error";
            if (((uVar11 & 0xff) < 0x1d) &&
               (pcVar23 = (&aMsg_69)[uVar11 & 0xff], pcVar23 == (char *)0x0)) {
              pcVar23 = "unknown error";
            }
          }
        }
        sqlite3ErrorMsg(plVar4,&DAT_004b7643,pcVar23);
        sqlite3_free(plVar25[2]);
      }
      else {
        sqlite3ErrorMsg(plVar4,&DAT_004b7643);
        sqlite3_free(plVar25[2]);
      }
      plVar25[2] = 0;
    }
  }
  return uVar13;
}

