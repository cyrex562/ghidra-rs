
void sqlite3AlterBeginAddColumn(long *param_1,long param_2)

{
  undefined8 *puVar1;
  uint uVar2;
  undefined4 uVar3;
  byte bVar4;
  short sVar5;
  uint uVar6;
  int iVar7;
  undefined8 *puVar8;
  long *plVar9;
  ____u8 dest;
  usize uVar10;
  byte *dest_00;
  char *pcVar11;
  undefined8 uVar12;
  char cVar13;
  long lVar14;
  long lVar15;
  long lVar16;
  long lVar17;
  c_char *s;
  ulong uVar18;
  
  lVar17 = *param_1;
  if (*(char *)(lVar17 + 99) == '\0') {
    if (*(long *)(param_2 + 8) == 0) {
      puVar8 = (undefined8 *)(param_2 + 0x10);
    }
    else {
      lVar14 = -0x100000000;
      plVar9 = (long *)(*(long *)(lVar17 + 0x20) + 0x18);
      do {
        lVar16 = *plVar9;
        lVar14 = lVar14 + 0x100000000;
        plVar9 = plVar9 + 4;
      } while (lVar16 != *(long *)(param_2 + 8));
      puVar8 = (undefined8 *)(*(long *)(lVar17 + 0x20) + (lVar14 >> 0x1b));
    }
    puVar8 = (undefined8 *)sqlite3LocateTable(param_1,0,*(undefined8 *)(param_2 + 0x18),*puVar8);
    if (puVar8 != (undefined8 *)0x0) {
      if (*(char *)((long)puVar8 + 0x3f) == '\x02') {
        pcVar11 = "Cannot add a column to a view";
      }
      else {
        if (*(char *)((long)puVar8 + 0x3f) != '\x01') {
          iVar7 = isAlterableTable(param_1,puVar8);
          if (iVar7 == 0) {
            lVar14 = puVar8[0xc];
            plVar9 = param_1;
            if ((long *)param_1[0x14] != (long *)0x0) {
              plVar9 = (long *)param_1[0x14];
            }
            *(undefined1 *)((long)plVar9 + 0x21) = 1;
            if (lVar14 == 0) {
              lVar16 = -0x8000;
            }
            else {
              lVar16 = -0x100000000;
              plVar9 = (long *)(*(long *)(lVar17 + 0x20) + 0x18);
              do {
                lVar15 = *plVar9;
                lVar16 = lVar16 + 0x100000000;
                plVar9 = plVar9 + 4;
              } while (lVar15 != lVar14);
              lVar16 = lVar16 >> 0x20;
            }
            plVar9 = (long *)sqlite3DbMallocRawNN(lVar17,0x68);
            if (plVar9 != (long *)0x0) {
              plVar9[0xc] = 0;
              plVar9[1] = 0;
              *plVar9 = 0;
              plVar9[3] = 0;
              plVar9[2] = 0;
              plVar9[5] = 0;
              plVar9[4] = 0;
              plVar9[7] = 0;
              plVar9[6] = 0;
              plVar9[9] = 0;
              plVar9[8] = 0;
              plVar9[0xb] = 0;
              plVar9[10] = 0;
              sVar5 = *(short *)((long)puVar8 + 0x36);
              param_1[0x27] = (long)plVar9;
              uVar6 = (int)sVar5 - 1;
              *(short *)((long)plVar9 + 0x36) = sVar5;
              uVar2 = (int)sVar5 + 6;
              if (-1 < (int)uVar6) {
                uVar2 = uVar6;
              }
              *(undefined4 *)((long)plVar9 + 0x2c) = 1;
              uVar18 = -(ulong)(uVar2 >> 0x1f) & 0xfffffff000000000 |
                       (ulong)(uVar2 & 0xfffffff8) << 4;
              dest = (____u8)sqlite3DbMallocRawNN(lVar17,uVar18 + 0x80);
              if (dest != (____u8)0x0) {
                fastMemset(dest,0,uVar18 + 0x80);
              }
              uVar12 = *puVar8;
              plVar9[1] = (long)dest;
              lVar14 = sqlite3MPrintf(lVar17,"sqlite_altertab_%s",uVar12);
              *plVar9 = lVar14;
              if (((____u8)plVar9[1] != (____u8)0x0) && (lVar14 != 0)) {
                memcpyFast((____u8)plVar9[1],(____const_u8)puVar8[1],
                           (long)*(short *)((long)plVar9 + 0x36) << 4);
                if (0 < *(short *)((long)plVar9 + 0x36)) {
                  lVar14 = 0;
                  do {
                    puVar1 = (undefined8 *)(plVar9[1] + lVar14 * 0x10);
                    s = (c_char *)*puVar1;
                    if (s == (c_char *)0x0) {
LAB_0109d20c:
                      cVar13 = '\0';
                      *puVar1 = 0;
                    }
                    else {
                      uVar10 = strlen(s);
                      dest_00 = (byte *)sqlite3DbMallocRawNN(lVar17,uVar10 + 1);
                      if (dest_00 == (____u8)0x0) goto LAB_0109d20c;
                      memcpyFast(dest_00,s,uVar10 + 1);
                      *puVar1 = dest_00;
                      bVar4 = *dest_00;
                      if (bVar4 == 0) {
                        cVar13 = '\0';
                      }
                      else {
                        cVar13 = '\0';
                        do {
                          dest_00 = dest_00 + 1;
                          uVar18 = (ulong)bVar4;
                          bVar4 = *dest_00;
                          cVar13 = sqlite3UpperToLower[uVar18] + cVar13;
                        } while (bVar4 != 0);
                      }
                    }
                    sVar5 = *(short *)((long)plVar9 + 0x36);
                    lVar14 = lVar14 + 1;
                    *(char *)((long)puVar1 + 0xb) = cVar13;
                  } while (lVar14 < sVar5);
                }
                lVar14 = sqlite3ExprListDup(lVar17,puVar8[10],0);
                plVar9[10] = lVar14;
                plVar9[0xc] = *(long *)(*(long *)(lVar17 + 0x20) + lVar16 * 0x20 + 0x18);
                uVar3 = *(undefined4 *)(puVar8 + 8);
                *(undefined4 *)((long)plVar9 + 0x2c) = 1;
                *(undefined4 *)(plVar9 + 8) = uVar3;
              }
            }
          }
          goto LAB_0109d0c8;
        }
        pcVar11 = "virtual tables may not be altered";
      }
      sqlite3ErrorMsg(param_1,pcVar11);
    }
  }
LAB_0109d0c8:
  sqlite3SrcListDelete(lVar17,param_2);
  return;
}

