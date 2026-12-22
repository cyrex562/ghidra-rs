
undefined8 sqlite3RowSetTest(undefined8 *param_1,int param_2,long param_3)

{
  long ****pppplVar1;
  long lVar2;
  long ***ppplVar3;
  long ****pppplVar4;
  long *plVar5;
  undefined8 uVar6;
  long ***ppplVar7;
  undefined8 *puVar8;
  long ****pppplVar9;
  long ****pppplVar10;
  long lVar11;
  undefined8 *puVar12;
  ulong uVar13;
  long **pplVar14;
  long ***ppplVar15;
  ulong uVar16;
  undefined8 *puVar17;
  long in_FS_OFFSET;
  long ****local_60;
  long ****local_58;
  long ****local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(int *)((long)param_1 + 0x34) == param_2) goto LAB_0040e1a0;
  pppplVar9 = (long ****)param_1[2];
  if (pppplVar9 != (long ****)0x0) {
    if ((*(byte *)((long)param_1 + 0x32) & 1) == 0) {
      pppplVar9 = (long ****)rowSetEntrySort(pppplVar9);
    }
    lVar11 = param_1[5];
    if (lVar11 != 0) {
LAB_0040e080:
      ppplVar7 = *(long ****)(lVar11 + 0x10);
      if (ppplVar7 != (long ***)0x0) {
        pplVar14 = ppplVar7[2];
        pppplVar4 = (long ****)&local_60;
        if (pplVar14 == (long **)0x0) goto LAB_0040e0ca;
        do {
          rowSetTreeToList(pplVar14,pppplVar4,&local_58);
          local_58[1] = ppplVar7;
          ppplVar3 = (long ***)ppplVar7[1];
          ppplVar15 = ppplVar7;
          while( true ) {
            ppplVar7 = ppplVar3;
            if (ppplVar7 == (long ***)0x0) {
              *(undefined8 *)(lVar11 + 0x10) = 0;
              ppplVar7 = *pppplVar9;
              ppplVar15 = *local_60;
              pppplVar4 = local_60;
              pppplVar10 = (long ****)&local_58;
              goto LAB_0040e0f0;
            }
            pppplVar4 = (long ****)(ppplVar15 + 1);
            pplVar14 = ppplVar7[2];
            if (pplVar14 != (long **)0x0) break;
LAB_0040e0ca:
            *pppplVar4 = ppplVar7;
            ppplVar3 = (long ***)ppplVar7[1];
            ppplVar15 = ppplVar7;
          }
        } while( true );
      }
      pppplVar4 = (long ****)pppplVar9[1];
      *(undefined1 (*) [16])(pppplVar9 + 1) = (undefined1  [16])0x0;
      if (pppplVar4 != (long ****)0x0) {
        uVar16 = 1;
        while( true ) {
          pppplVar10 = pppplVar4;
          local_58 = (long ****)pppplVar10[1];
          uVar13 = uVar16 & 0xffffffff;
          uVar16 = (ulong)((int)uVar16 + 1);
          pppplVar10[2] = (long ***)pppplVar9;
          pppplVar9 = pppplVar10;
          ppplVar7 = (long ***)rowSetNDeepTree(&local_58,uVar13);
          pppplVar9[1] = ppplVar7;
          if (local_58 == (long ****)0x0) break;
          pppplVar4 = local_58;
          pppplVar9 = pppplVar10;
        }
      }
      *(long *****)(lVar11 + 0x10) = pppplVar9;
      goto LAB_0040e186;
    }
    puVar12 = param_1 + 5;
LAB_0040e246:
    if (*(short *)(param_1 + 6) == 0) {
      puVar8 = (undefined8 *)sqlite3DbMallocRawNN(param_1[1],0x3f8);
      if (puVar8 != (undefined8 *)0x0) {
        puVar17 = puVar8 + 1;
        *puVar8 = *param_1;
        *param_1 = puVar8;
        *(undefined2 *)(param_1 + 6) = 0x29;
        param_1[4] = puVar8 + 4;
        *puVar12 = puVar17;
        goto LAB_0040e279;
      }
      *puVar12 = 0;
    }
    else {
      puVar17 = (undefined8 *)param_1[4];
      *(short *)(param_1 + 6) = *(short *)(param_1 + 6) + -1;
      param_1[4] = puVar17 + 3;
      *puVar12 = puVar17;
      if (puVar17 != (undefined8 *)0x0) {
LAB_0040e279:
        puVar17[1] = 0;
        pppplVar4 = (long ****)pppplVar9[1];
        *puVar17 = 0;
        *(undefined1 (*) [16])(pppplVar9 + 1) = (undefined1  [16])0x0;
        if (pppplVar4 != (long ****)0x0) {
          uVar16 = 1;
          while( true ) {
            pppplVar10 = pppplVar4;
            local_58 = (long ****)pppplVar10[1];
            uVar13 = uVar16 & 0xffffffff;
            uVar16 = (ulong)((int)uVar16 + 1);
            pppplVar10[2] = (long ***)pppplVar9;
            pppplVar9 = pppplVar10;
            ppplVar7 = (long ***)rowSetNDeepTree(&local_58,uVar13);
            pppplVar9[1] = ppplVar7;
            if (local_58 == (long ****)0x0) break;
            pppplVar4 = local_58;
            pppplVar9 = pppplVar10;
          }
        }
        puVar17[2] = pppplVar9;
      }
    }
LAB_0040e186:
    *(ushort *)((long)param_1 + 0x32) = *(ushort *)((long)param_1 + 0x32) | 1;
    *(undefined1 (*) [16])(param_1 + 2) = (undefined1  [16])0x0;
  }
  *(int *)((long)param_1 + 0x34) = param_2;
LAB_0040e1a0:
  lVar11 = param_1[5];
  do {
    if (lVar11 == 0) {
      uVar6 = 0;
LAB_0040e1e5:
      if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return uVar6;
    }
    for (plVar5 = *(long **)(lVar11 + 0x10); plVar5 != (long *)0x0; plVar5 = (long *)plVar5[2]) {
      while (*plVar5 < param_3) {
        plVar5 = (long *)plVar5[1];
        if (plVar5 == (long *)0x0) goto LAB_0040e1c3;
      }
      if (*plVar5 <= param_3) {
        uVar6 = 1;
        goto LAB_0040e1e5;
      }
    }
LAB_0040e1c3:
    lVar11 = *(long *)(lVar11 + 8);
  } while( true );
LAB_0040e0f0:
  lVar2 = (long)ppplVar15 - (long)ppplVar7;
  while ((long)ppplVar15 <= (long)ppplVar7) {
    if (SBORROW8((long)ppplVar15,(long)ppplVar7) != lVar2 < 0) {
      pppplVar10[1] = (long ***)pppplVar4;
      pppplVar10 = pppplVar4;
    }
    pppplVar4 = (long ****)pppplVar4[1];
    if (pppplVar4 == (long ****)0x0) {
      pppplVar10[1] = (long ***)pppplVar9;
      lVar2 = *(long *)(lVar11 + 8);
      pppplVar9 = local_50;
      goto joined_r0x0040e220;
    }
    ppplVar15 = *pppplVar4;
    lVar2 = (long)ppplVar15 - (long)ppplVar7;
  }
  pppplVar10[1] = (long ***)pppplVar9;
  pppplVar1 = (long ****)pppplVar9[1];
  if (pppplVar1 == (long ****)0x0) goto LAB_0040e230;
  ppplVar7 = *pppplVar1;
  pppplVar10 = pppplVar9;
  pppplVar9 = pppplVar1;
  goto LAB_0040e0f0;
LAB_0040e230:
  pppplVar9[1] = (long ***)pppplVar4;
  lVar2 = *(long *)(lVar11 + 8);
  pppplVar9 = local_50;
joined_r0x0040e220:
  if (lVar2 == 0) {
    puVar12 = (undefined8 *)(lVar11 + 8);
    goto LAB_0040e246;
  }
  lVar11 = lVar2;
  local_50 = pppplVar9;
  goto LAB_0040e080;
}

