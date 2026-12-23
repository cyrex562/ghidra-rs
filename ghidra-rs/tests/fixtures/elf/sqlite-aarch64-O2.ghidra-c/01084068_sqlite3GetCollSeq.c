
undefined8 * sqlite3GetCollSeq(long *param_1,byte param_2,undefined8 *param_3,c_char *param_4)

{
  uint *puVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  int iVar5;
  usize uVar6;
  ____u8 dest;
  undefined8 *puVar7;
  byte *pbVar8;
  byte *pbVar9;
  long lVar10;
  undefined8 uVar11;
  undefined1 *puVar12;
  uint uVar13;
  ulong uVar14;
  byte *pbVar15;
  undefined8 *puVar16;
  int *piVar17;
  int *piVar18;
  long lVar19;
  undefined8 uVar20;
  undefined8 uVar21;
  undefined8 uVar22;
  
  lVar19 = *param_1;
  if (param_3 == (undefined8 *)0x0) {
    if (param_4 != (c_char *)0x0) {
      puVar1 = (uint *)(lVar19 + 0x260);
      if (*(long *)(lVar19 + 0x270) == 0) {
        uVar13 = *(uint *)(lVar19 + 0x264);
      }
      else {
        bVar3 = *param_4;
        if (bVar3 == 0) {
          uVar13 = 0;
        }
        else {
          uVar13 = 0;
          pbVar15 = param_4;
          do {
            pbVar15 = pbVar15 + 1;
            uVar14 = (ulong)bVar3;
            bVar3 = *pbVar15;
            uVar13 = (uVar13 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
          } while (bVar3 != 0);
        }
        uVar2 = *puVar1;
        uVar4 = 0;
        if (uVar2 != 0) {
          uVar4 = uVar13 / uVar2;
        }
        puVar1 = (uint *)(*(long *)(lVar19 + 0x270) + (ulong)(uVar13 - uVar4 * uVar2) * 0x10);
        uVar13 = *puVar1;
      }
      if (uVar13 != 0) {
        puVar12 = (undefined1 *)(puVar1 + 2);
LAB_010841bc:
        puVar12 = *(undefined1 **)puVar12;
        uVar13 = uVar13 - 1;
        pbVar15 = *(byte **)((long)puVar12 + 0x18);
        pbVar8 = param_4;
        do {
          bVar3 = *pbVar15;
          if (bVar3 == *pbVar8) {
            if (bVar3 == 0) goto LAB_01084104;
          }
          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar8]) goto LAB_01084200;
          pbVar15 = pbVar15 + 1;
          pbVar8 = pbVar8 + 1;
        } while( true );
      }
      puVar12 = findElementWithHash_nullElement;
      goto LAB_01084104;
    }
    param_3 = *(undefined8 **)(lVar19 + 0x10);
    goto joined_r0x0108411c;
  }
LAB_01084090:
  if (param_3[3] != 0) {
    return param_3;
  }
  goto LAB_01084120;
LAB_01084200:
  if (uVar13 == 0) goto code_r0x01084204;
  goto LAB_010841bc;
LAB_01084570:
  if (uVar13 == 0) goto code_r0x01084574;
  goto LAB_0108452c;
code_r0x01084574:
  puVar12 = findElementWithHash_nullElement;
  goto LAB_010843a0;
LAB_0108449c:
  if (iVar5 == 0) goto LAB_010844a0;
  goto LAB_01084458;
code_r0x01084204:
  puVar12 = findElementWithHash_nullElement;
LAB_01084104:
  if (*(long *)((long)puVar12 + 0x10) != 0) {
    param_3 = (undefined8 *)(*(long *)((long)puVar12 + 0x10) + (ulong)param_2 * 0x28 + -0x28);
joined_r0x0108411c:
    if (param_3 != (undefined8 *)0x0) goto LAB_01084090;
  }
LAB_01084120:
  if (*(long *)(lVar19 + 0x170) == 0) {
LAB_01084298:
    if (*(long *)(lVar19 + 0x178) != 0) {
      puVar7 = (undefined8 *)sqlite3DbMallocRawNN(lVar19,0x38);
      if (puVar7 != (undefined8 *)0x0) {
        puVar7[1] = 0;
        *puVar7 = 0;
        puVar7[3] = 0;
        puVar7[2] = 0;
        puVar7[5] = 0;
        puVar7[4] = 0;
        *(undefined2 *)(puVar7 + 1) = 1;
        puVar7[5] = lVar19;
        puVar7[6] = 0;
        sqlite3VdbeMemSetStr(puVar7,param_4,0xffffffffffffffff,1,0);
        if ((((*(ushort *)(puVar7 + 1) ^ 0xffff) & 0x202) == 0) &&
           (*(char *)((long)puVar7 + 10) == '\x02')) {
          lVar10 = puVar7[2];
        }
        else {
          if ((*(ushort *)(puVar7 + 1) & 1) != 0) goto LAB_01084330;
          lVar10 = valueToText(puVar7,2);
        }
        if (lVar10 != 0) {
          (**(code **)(lVar19 + 0x178))
                    (*(undefined8 *)(lVar19 + 0x180),lVar19,*(undefined1 *)(lVar19 + 0x60));
        }
      }
LAB_01084330:
      sqlite3ValueFree(puVar7);
    }
    if (param_4 != (c_char *)0x0) goto LAB_0108433c;
LAB_01084380:
    puVar7 = *(undefined8 **)(lVar19 + 0x10);
  }
  else {
    if (param_4 == (c_char *)0x0) goto LAB_01084380;
    uVar6 = strlen(param_4);
    dest = (____u8)sqlite3DbMallocRawNN(lVar19,uVar6 + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,param_4,uVar6 + 1);
      (**(code **)(lVar19 + 0x170))(*(undefined8 *)(lVar19 + 0x180),lVar19,param_2,dest);
      if (*(long *)(lVar19 + 0x2f8) != 0) {
        measureAllocationSize(lVar19,dest);
        goto LAB_01084298;
      }
      if (dest < *(____u8 *)(lVar19 + 0x1e8)) {
        if (dest < *(____u8 *)(lVar19 + 0x1d8)) {
          if (dest < *(____u8 *)(lVar19 + 0x1e0)) goto LAB_01084230;
          uVar11 = *(undefined8 *)(lVar19 + 0x1c0);
          *(____u8 *)(lVar19 + 0x1c0) = dest;
        }
        else {
          uVar11 = *(undefined8 *)(lVar19 + 0x1d0);
          *(____u8 *)(lVar19 + 0x1d0) = dest;
        }
        *(undefined8 *)dest = uVar11;
      }
      else {
LAB_01084230:
        if (sqlite3Config != 0) {
          iVar5 = (*DAT_01118580)(dest);
          sqlite3Stat = sqlite3Stat - iVar5;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(dest);
      }
      goto LAB_01084298;
    }
LAB_0108433c:
    puVar1 = (uint *)(lVar19 + 0x260);
    if (*(long *)(lVar19 + 0x270) == 0) {
      uVar13 = *(uint *)(lVar19 + 0x264);
    }
    else {
      bVar3 = *param_4;
      if (bVar3 == 0) {
        uVar13 = 0;
      }
      else {
        uVar13 = 0;
        pbVar15 = param_4;
        do {
          pbVar15 = pbVar15 + 1;
          uVar14 = (ulong)bVar3;
          bVar3 = *pbVar15;
          uVar13 = (uVar13 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
        } while (bVar3 != 0);
      }
      uVar2 = *puVar1;
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = uVar13 / uVar2;
      }
      puVar1 = (uint *)(*(long *)(lVar19 + 0x270) + (ulong)(uVar13 - uVar4 * uVar2) * 0x10);
      uVar13 = *puVar1;
    }
    if (uVar13 != 0) {
      puVar12 = (undefined1 *)(puVar1 + 2);
LAB_0108452c:
      puVar12 = *(undefined1 **)puVar12;
      uVar13 = uVar13 - 1;
      pbVar15 = *(byte **)((long)puVar12 + 0x18);
      pbVar8 = param_4;
      do {
        bVar3 = *pbVar15;
        if (bVar3 == *pbVar8) {
          if (bVar3 == 0) goto LAB_010843a0;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar8]) goto LAB_01084570;
        pbVar15 = pbVar15 + 1;
        pbVar8 = pbVar8 + 1;
      } while( true );
    }
    puVar12 = findElementWithHash_nullElement;
LAB_010843a0:
    if (*(long *)((long)puVar12 + 0x10) == 0) goto LAB_010844c8;
    puVar7 = (undefined8 *)(*(long *)((long)puVar12 + 0x10) + (ulong)param_2 * 0x28 + -0x28);
  }
  if (puVar7 != (undefined8 *)0x0) {
    if (puVar7[3] != 0) {
      return puVar7;
    }
    pbVar15 = (byte *)*puVar7;
    lVar10 = 0;
    do {
      if (pbVar15 == (byte *)0x0) {
        puVar16 = *(undefined8 **)(lVar19 + 0x10);
      }
      else {
        piVar17 = (int *)(lVar19 + 0x264);
        piVar18 = (int *)(lVar19 + 0x260);
        if (*(long *)(lVar19 + 0x270) != 0) {
          bVar3 = *pbVar15;
          if (bVar3 == 0) {
            uVar13 = 0;
          }
          else {
            uVar13 = 0;
            pbVar8 = pbVar15;
            do {
              uVar14 = (ulong)bVar3;
              pbVar8 = pbVar8 + 1;
              bVar3 = *pbVar8;
              uVar13 = (uVar13 + (byte)sqlite3UpperToLower[uVar14]) * -0x61c8864f;
            } while (bVar3 != 0);
          }
          uVar2 = *(uint *)(lVar19 + 0x260);
          uVar4 = 0;
          if (uVar2 != 0) {
            uVar4 = uVar13 / uVar2;
          }
          piVar17 = (int *)(*(long *)(lVar19 + 0x270) + (ulong)(uVar13 - uVar4 * uVar2) * 0x10);
          piVar18 = piVar17;
        }
        iVar5 = *piVar17;
        if (iVar5 != 0) {
          puVar12 = (undefined1 *)(piVar18 + 2);
LAB_01084458:
          puVar12 = *(undefined1 **)puVar12;
          iVar5 = iVar5 + -1;
          pbVar8 = *(byte **)((long)puVar12 + 0x18);
          pbVar9 = pbVar15;
          do {
            bVar3 = *pbVar8;
            if (bVar3 == *pbVar9) {
              if (bVar3 == 0) goto LAB_010844a4;
            }
            else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar9]) goto LAB_0108449c;
            pbVar8 = pbVar8 + 1;
            pbVar9 = pbVar9 + 1;
          } while( true );
        }
LAB_010844a0:
        puVar12 = findElementWithHash_nullElement;
LAB_010844a4:
        puVar16 = (undefined8 *)
                  (*(long *)((long)puVar12 + 0x10) +
                   (ulong)*(byte *)((long)&synthCollSeq_aEnc + lVar10) * 0x28 + -0x28);
      }
      if (puVar16[3] != 0) {
        uVar22 = puVar16[1];
        uVar21 = *puVar16;
        uVar20 = puVar16[3];
        uVar11 = puVar16[2];
        puVar7[4] = 0;
        puVar7[1] = uVar22;
        *puVar7 = uVar21;
        puVar7[3] = uVar20;
        puVar7[2] = uVar11;
        return puVar7;
      }
      lVar10 = lVar10 + 1;
    } while (lVar10 != 3);
  }
LAB_010844c8:
  sqlite3ErrorMsg(param_1,"no such collation sequence: %s",param_4);
  *(undefined4 *)(param_1 + 3) = 0x101;
  return (undefined8 *)0x0;
}

