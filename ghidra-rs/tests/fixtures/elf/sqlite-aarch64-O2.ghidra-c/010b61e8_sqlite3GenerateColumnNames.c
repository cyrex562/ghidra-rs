
void sqlite3GenerateColumnNames(long *param_1,long param_2)

{
  uint *puVar1;
  char *pcVar2;
  ushort uVar3;
  usize uVar4;
  ____u8 dest;
  undefined8 uVar5;
  c_char *s;
  code *pcVar6;
  long lVar7;
  undefined8 *puVar8;
  long lVar9;
  long *plVar10;
  uint *puVar11;
  long lVar12;
  long lVar13;
  ulong uVar14;
  ulong uVar15;
  long *local_98;
  undefined8 uStack_90;
  undefined8 local_80;
  
  if (*(char *)((long)param_1 + 0x10b) != '\0') {
    return;
  }
  if (*(char *)((long)param_1 + 0x1c) == '\0') {
    plVar10 = (long *)param_1[2];
    lVar7 = *param_1;
    do {
      lVar13 = param_2;
      param_2 = *(long *)(lVar13 + 0x50);
    } while (*(long *)(lVar13 + 0x50) != 0);
    puVar1 = *(uint **)(lVar13 + 0x20);
    uVar5 = *(undefined8 *)(lVar13 + 0x28);
    *(undefined1 *)((long)param_1 + 0x1c) = 1;
    uVar14 = *(ulong *)(lVar7 + 0x30);
    sqlite3VdbeSetNumCols(plVar10,*puVar1);
    if (0 < (int)*puVar1) {
      lVar12 = 0;
      lVar13 = 0;
      puVar11 = puVar1 + 4;
      do {
        pcVar2 = *(char **)(puVar11 + -2);
        s = *(c_char **)puVar11;
        if ((s == (c_char *)0x0) || ((*(byte *)((long)puVar11 + 9) & 3) != 0)) {
          if (((uVar14 & 0x44) == 0) || (*pcVar2 != -0x5a)) {
            if (s == (c_char *)0x0) {
              dest = (____u8)sqlite3MPrintf(lVar7,"column%d",(int)lVar13 + 1);
            }
            else {
              uVar4 = strlen(s);
              dest = (____u8)sqlite3DbMallocRawNN(lVar7,uVar4 + 1);
              if (dest != (____u8)0x0) {
                memcpyFast(dest,s,uVar4 + 1);
              }
            }
            s = dest;
            if (*(char *)(*plVar10 + 99) == '\0') {
              lVar9 = plVar10[0x14];
LAB_010b62a0:
              pcVar6 = sqlite3OomFault;
              goto LAB_010b62b0;
            }
          }
          else {
            uVar3 = *(ushort *)(pcVar2 + 0x30);
            puVar8 = *(undefined8 **)(pcVar2 + 0x40);
            if (((short)uVar3 < 0) && (uVar3 = *(ushort *)((long)puVar8 + 0x34), (short)uVar3 < 0))
            {
              s = (c_char *)0x1003945;
            }
            else {
              s = *(c_char **)(puVar8[1] + (ulong)uVar3 * 0x10);
            }
            if (((uint)uVar14 >> 2 & 1) == 0) {
              if (*(char *)(*plVar10 + 99) == '\0') {
                lVar9 = plVar10[0x14];
                goto LAB_010b6380;
              }
            }
            else {
              s = (c_char *)sqlite3MPrintf(lVar7,"%s.%s",*puVar8);
              if (*(char *)(*plVar10 + 99) == '\0') {
                lVar9 = plVar10[0x14];
                goto LAB_010b62a0;
              }
            }
          }
        }
        else if (*(char *)(*plVar10 + 99) == '\0') {
          lVar9 = plVar10[0x14];
LAB_010b6380:
          pcVar6 = (code *)0xffffffffffffffff;
LAB_010b62b0:
          sqlite3VdbeMemSetStr(lVar9 + lVar12,s,0xffffffffffffffff,1,pcVar6);
        }
        uVar15 = (ulong)(int)*puVar1;
        lVar13 = lVar13 + 1;
        puVar11 = puVar11 + 6;
        lVar12 = lVar12 + 0x38;
      } while (lVar13 < (long)uVar15);
      plVar10 = (long *)param_1[2];
      local_80 = 0;
      if (0 < (int)*puVar1) {
        lVar13 = 0;
        lVar7 = 0;
        lVar12 = 8;
        local_98 = param_1;
        uStack_90 = uVar5;
        do {
          uVar5 = columnTypeImpl(&local_98,*(undefined8 *)((long)puVar1 + lVar12));
          if (*(char *)(*plVar10 + 99) == '\0') {
            sqlite3VdbeMemSetStr
                      (plVar10[0x14] + (ulong)*(ushort *)(plVar10 + 0x19) * 0x38 + lVar13,uVar5,
                       0xffffffffffffffff,1,0xffffffffffffffff);
            uVar15 = (ulong)*puVar1;
          }
          lVar7 = lVar7 + 1;
          lVar13 = lVar13 + 0x38;
          lVar12 = lVar12 + 0x18;
        } while (lVar7 < (int)uVar15);
      }
    }
  }
  return;
}

