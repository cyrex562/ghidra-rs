
long sqlite3LocateTable(long *param_1,uint param_2,byte *param_3,long param_4)

{
  bool bVar1;
  char *pcVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  long lVar7;
  undefined8 *puVar8;
  usize uVar9;
  ____u8 puVar10;
  ____u8 dest;
  long lVar11;
  undefined8 uVar12;
  uint *puVar13;
  undefined1 *puVar14;
  uint *puVar15;
  uint uVar16;
  ulong uVar17;
  byte *pbVar18;
  byte *pbVar19;
  long *plVar20;
  long lVar21;
  c_char *pcVar22;
  undefined8 *local_68;
  
  lVar21 = *param_1;
  uVar16 = *(uint *)(lVar21 + 0x2c);
  if (((uVar16 >> 4 & 1) == 0) && (*(char *)(lVar21 + 0xc5) == '\0')) {
    lVar7 = *(long *)(*(long *)(lVar21 + 0x20) + 0x18);
    *(undefined1 *)(lVar21 + 0x60) = *(undefined1 *)(lVar7 + 0x71);
    if (((*(byte *)(lVar7 + 0x72) & 1) == 0) &&
       (iVar6 = sqlite3InitOne(lVar21,0,param_1 + 1,0), iVar6 != 0)) {
LAB_0103f7f0:
      *(int *)(param_1 + 3) = iVar6;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return 0;
    }
    uVar3 = *(uint *)(lVar21 + 0x28);
    if (1 < (int)uVar3) {
      lVar7 = (ulong)uVar3 * 0x20 + -8;
      uVar17 = (ulong)uVar3;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(lVar21 + 0x20) + lVar7) + 0x72) & 1) == 0) &&
           (iVar6 = sqlite3InitOne(lVar21,(int)uVar17 + -1,param_1 + 1,0), iVar6 != 0))
        goto LAB_0103f7f0;
        lVar7 = lVar7 + -0x20;
        bVar1 = 2 < uVar17;
        uVar17 = uVar17 - 1;
      } while (bVar1);
    }
    if ((uVar16 & 1) == 0) {
      *(uint *)(lVar21 + 0x2c) = *(uint *)(lVar21 + 0x2c) & 0xfffffffe;
    }
    if (*(char *)(lVar21 + 0x6b) != '\0') {
      *(uint *)(lVar21 + 0x2c) = *(uint *)(lVar21 + 0x2c) | 0x10;
    }
  }
  lVar7 = sqlite3FindTable(lVar21,param_3,param_4);
  if (lVar7 != 0) {
    if (*(char *)(lVar7 + 0x3f) != '\x01') {
      return lVar7;
    }
    if (*(char *)((long)param_1 + 0x25) == '\0') {
      return lVar7;
    }
    goto LAB_0103f734;
  }
  if ((*(char *)((long)param_1 + 0x25) == '\0') && (*(char *)(lVar21 + 0xc5) == '\0')) {
    puVar13 = (uint *)(lVar21 + 0x218);
    if (*(long *)(lVar21 + 0x228) == 0) {
      puVar15 = (uint *)(lVar21 + 0x21c);
    }
    else {
      bVar4 = *param_3;
      if (bVar4 == 0) {
        uVar16 = 0;
      }
      else {
        uVar16 = 0;
        pbVar18 = param_3;
        do {
          pbVar18 = pbVar18 + 1;
          uVar17 = (ulong)bVar4;
          bVar4 = *pbVar18;
          uVar16 = (uVar16 + (byte)sqlite3UpperToLower[uVar17]) * -0x61c8864f;
        } while (bVar4 != 0);
      }
      uVar3 = *puVar13;
      uVar5 = 0;
      if (uVar3 != 0) {
        uVar5 = uVar16 / uVar3;
      }
      puVar13 = (uint *)(*(long *)(lVar21 + 0x228) + (ulong)(uVar16 - uVar5 * uVar3) * 0x10);
      puVar15 = puVar13;
    }
    uVar16 = *puVar15;
    if (uVar16 != 0) {
      puVar14 = (undefined1 *)(puVar13 + 2);
LAB_0103f8e4:
      puVar14 = *(undefined1 **)puVar14;
      uVar16 = uVar16 - 1;
      pbVar18 = *(byte **)((long)puVar14 + 0x18);
      pbVar19 = param_3;
      do {
        bVar4 = *pbVar18;
        if (bVar4 == *pbVar19) {
          if (bVar4 == 0) goto LAB_0103f93c;
        }
        else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar19]) goto LAB_0103f928;
        pbVar18 = pbVar18 + 1;
        pbVar19 = pbVar19 + 1;
      } while( true );
    }
    puVar14 = findElementWithHash_nullElement;
    goto LAB_0103f93c;
  }
LAB_0103f724:
  if (1 < param_2) {
    return 0;
  }
  *(undefined1 *)((long)param_1 + 0x1d) = 1;
LAB_0103f734:
  pcVar2 = "no such table";
  if ((param_2 & 1) != 0) {
    pcVar2 = "no such view";
  }
  if (param_4 == 0) {
    sqlite3ErrorMsg(param_1,"%s: %s",pcVar2,param_3);
  }
  else {
    sqlite3ErrorMsg(param_1,"%s: %s.%s",pcVar2,param_4,param_3);
  }
  return 0;
LAB_0103f928:
  if (uVar16 == 0) goto code_r0x0103f92c;
  goto LAB_0103f8e4;
code_r0x0103f92c:
  puVar14 = findElementWithHash_nullElement;
LAB_0103f93c:
  plVar20 = *(long **)((long)puVar14 + 0x10);
  if ((plVar20 != (long *)0x0) ||
     ((iVar6 = sqlite3_strnicmp(param_3,"pragma_",7), iVar6 == 0 &&
      (plVar20 = (long *)sqlite3PragmaVtabRegister(lVar21,param_3), plVar20 != (long *)0x0)))) {
    lVar21 = *plVar20;
    local_68 = (undefined8 *)0x0;
    if (plVar20[5] != 0) {
      return plVar20[5];
    }
    lVar7 = *param_1;
    if ((*(long *)(lVar21 + 8) == 0) || (*(long *)(lVar21 + 8) == *(long *)(lVar21 + 0x10))) {
      if (lVar7 == 0) {
        puVar8 = (undefined8 *)sqlite3Malloc(0x68);
      }
      else {
        puVar8 = (undefined8 *)sqlite3DbMallocRawNN(lVar7,0x68);
      }
      if (puVar8 != (undefined8 *)0x0) {
        puVar8[0xc] = 0;
        puVar8[1] = 0;
        *puVar8 = 0;
        puVar8[3] = 0;
        puVar8[2] = 0;
        puVar8[5] = 0;
        puVar8[4] = 0;
        puVar8[7] = 0;
        puVar8[6] = 0;
        puVar8[9] = 0;
        puVar8[8] = 0;
        puVar8[0xb] = 0;
        puVar8[10] = 0;
        pcVar22 = (c_char *)plVar20[1];
        if (pcVar22 != (c_char *)0x0) {
          uVar9 = strlen(pcVar22);
          if (lVar7 == 0) {
            puVar10 = (____u8)sqlite3Malloc(uVar9 + 1);
          }
          else {
            puVar10 = (____u8)sqlite3DbMallocRawNN(lVar7,uVar9 + 1);
          }
          if (puVar10 != (____u8)0x0) {
            memcpyFast(puVar10,pcVar22,uVar9 + 1);
            uVar16 = *(uint *)(puVar8 + 6);
            *puVar8 = puVar10;
            lVar11 = *(long *)(lVar7 + 0x20);
            plVar20[5] = (long)puVar8;
            *(undefined1 *)((long)puVar8 + 0x3f) = 1;
            uVar12 = *(undefined8 *)(lVar11 + 0x18);
            *(undefined2 *)((long)puVar8 + 0x34) = 0xffff;
            puVar8[0xc] = uVar12;
            *(undefined4 *)((long)puVar8 + 0x2c) = 1;
            *(uint *)(puVar8 + 6) = uVar16 | 0x8000;
            uVar9 = strlen(puVar10);
            dest = (____u8)sqlite3DbMallocRawNN(lVar7,uVar9 + 1);
            if (dest != (____u8)0x0) {
              memcpyFast(dest,puVar10,uVar9 + 1);
            }
            addModuleArgument(param_1,puVar8,dest);
            addModuleArgument(param_1,puVar8,0);
            pcVar22 = (c_char *)*puVar8;
            if (pcVar22 == (c_char *)0x0) {
              puVar10 = (____u8)0x0;
            }
            else {
              uVar9 = strlen(pcVar22);
              puVar10 = (____u8)sqlite3DbMallocRawNN(lVar7,uVar9 + 1);
              if (puVar10 != (____u8)0x0) {
                memcpyFast(puVar10,pcVar22,uVar9 + 1);
              }
            }
            addModuleArgument(param_1,puVar8,puVar10);
            iVar6 = vtabCallConstructor(lVar7,puVar8,plVar20,*(undefined8 *)(lVar21 + 0x10),
                                        &local_68);
            puVar8 = local_68;
            if (iVar6 == 0) {
              return plVar20[5];
            }
            sqlite3ErrorMsg(param_1,"%s",local_68);
            if (puVar8 == (undefined8 *)0x0) goto LAB_0103fc94;
            if (*(long *)(lVar7 + 0x2f8) != 0) {
              measureAllocationSize(lVar7,puVar8);
              goto LAB_0103fc94;
            }
            if (puVar8 < *(undefined8 **)(lVar7 + 0x1e8)) {
              if (puVar8 < *(undefined8 **)(lVar7 + 0x1d8)) {
                if (puVar8 < *(undefined8 **)(lVar7 + 0x1e0)) goto LAB_0103fc0c;
                uVar12 = *(undefined8 *)(lVar7 + 0x1c0);
                *(undefined8 **)(lVar7 + 0x1c0) = puVar8;
              }
              else {
                uVar12 = *(undefined8 *)(lVar7 + 0x1d0);
                *(undefined8 **)(lVar7 + 0x1d0) = puVar8;
              }
              *puVar8 = uVar12;
            }
            else {
LAB_0103fc0c:
              if (sqlite3Config != 0) {
                iVar6 = (*DAT_01118580)(puVar8);
                sqlite3Stat = sqlite3Stat - iVar6;
                DAT_0111a540 = DAT_0111a540 + -1;
              }
              (*DAT_01118570)(puVar8);
            }
LAB_0103fc94:
            lVar21 = plVar20[5];
            if (lVar21 == 0) {
              return 0;
            }
            lVar11 = *(long *)(lVar7 + 0x2f8);
            *(uint *)(lVar21 + 0x30) = *(uint *)(lVar21 + 0x30) | 0x4000;
            if ((lVar11 != 0) ||
               (iVar6 = *(int *)(lVar21 + 0x2c) + -1, *(int *)(lVar21 + 0x2c) = iVar6, iVar6 == 0))
            {
              deleteTable(lVar7);
            }
            plVar20[5] = 0;
            return 0;
          }
        }
        *puVar8 = 0;
        if (lVar7 == 0) {
LAB_0103fb98:
          if (sqlite3Config != 0) {
            iVar6 = (*DAT_01118580)(puVar8);
            sqlite3Stat = sqlite3Stat - iVar6;
            DAT_0111a540 = DAT_0111a540 + -1;
          }
          (*DAT_01118570)(puVar8);
        }
        else if (*(long *)(lVar7 + 0x2f8) == 0) {
          if (*(undefined8 **)(lVar7 + 0x1e8) <= puVar8) goto LAB_0103fb98;
          if (puVar8 < *(undefined8 **)(lVar7 + 0x1d8)) {
            if (puVar8 < *(undefined8 **)(lVar7 + 0x1e0)) goto LAB_0103fb98;
            uVar12 = *(undefined8 *)(lVar7 + 0x1c0);
            *(undefined8 **)(lVar7 + 0x1c0) = puVar8;
            *puVar8 = uVar12;
          }
          else {
            uVar12 = *(undefined8 *)(lVar7 + 0x1d0);
            *(undefined8 **)(lVar7 + 0x1d0) = puVar8;
            *puVar8 = uVar12;
          }
        }
        else {
          measureAllocationSize(lVar7,puVar8);
        }
      }
    }
  }
  goto LAB_0103f724;
}

