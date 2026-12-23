
undefined1 vdbeSorterSort(long param_1,undefined8 *param_2)

{
  code *pcVar1;
  code *pcVar2;
  undefined2 uVar3;
  int iVar4;
  long *plVar5;
  long lVar6;
  undefined4 **ppuVar7;
  undefined4 *puVar8;
  long lVar9;
  undefined4 *puVar10;
  undefined4 *puVar11;
  undefined4 *local_270 [65];
  undefined4 local_64;
  undefined4 *local_48;
  
  lVar6 = *(long *)(param_1 + 0x10);
  if (*(long *)(param_1 + 0x18) == 0) {
    lVar9 = *(long *)(lVar6 + 0x28);
    lVar6 = (ulong)*(ushort *)(lVar9 + 6) * 0x38;
    if (*(long *)(lVar9 + 0x10) == 0) {
      plVar5 = (long *)sqlite3Malloc(lVar6 + 0x50);
    }
    else {
      plVar5 = (long *)sqlite3DbMallocRawNN(*(long *)(lVar9 + 0x10),lVar6 + 0x50);
    }
    if (plVar5 == (long *)0x0) {
      *(undefined8 *)(param_1 + 0x18) = 0;
      return 7;
    }
    *plVar5 = lVar9;
    plVar5[1] = (long)(plVar5 + 3);
    lVar6 = *(long *)(param_1 + 0x10);
    *(long **)(param_1 + 0x18) = plVar5;
    uVar3 = *(undefined2 *)(*(long *)(lVar6 + 0x28) + 6);
    *(undefined1 *)((long)plVar5 + 0x13) = 0;
    *(undefined2 *)(plVar5 + 2) = uVar3;
  }
  pcVar1 = vdbeSorterCompareText;
  if (*(char *)(lVar6 + 0x5c) != '\x02') {
    pcVar1 = vdbeSorterCompare;
  }
  local_48 = (undefined4 *)*param_2;
  pcVar2 = vdbeSorterCompareInt;
  if (*(char *)(lVar6 + 0x5c) != '\x01') {
    pcVar2 = pcVar1;
  }
  local_270[1] = (undefined4 *)0x0;
  local_270[0] = (undefined4 *)0x0;
  local_270[3] = (undefined4 *)0x0;
  local_270[2] = (undefined4 *)0x0;
  local_270[5] = (undefined4 *)0x0;
  local_270[4] = (undefined4 *)0x0;
  local_270[7] = (undefined4 *)0x0;
  local_270[6] = (undefined4 *)0x0;
  *(code **)(param_1 + 0x40) = pcVar2;
  local_270[9] = (undefined4 *)0x0;
  local_270[8] = (undefined4 *)0x0;
  local_270[0xb] = (undefined4 *)0x0;
  local_270[10] = (undefined4 *)0x0;
  local_270[0xd] = (undefined4 *)0x0;
  local_270[0xc] = (undefined4 *)0x0;
  local_270[0xf] = (undefined4 *)0x0;
  local_270[0xe] = (undefined4 *)0x0;
  local_270[0x11] = (undefined4 *)0x0;
  local_270[0x10] = (undefined4 *)0x0;
  local_270[0x13] = (undefined4 *)0x0;
  local_270[0x12] = (undefined4 *)0x0;
  local_270[0x15] = (undefined4 *)0x0;
  local_270[0x14] = (undefined4 *)0x0;
  local_270[0x17] = (undefined4 *)0x0;
  local_270[0x16] = (undefined4 *)0x0;
  local_270[0x19] = (undefined4 *)0x0;
  local_270[0x18] = (undefined4 *)0x0;
  local_270[0x1b] = (undefined4 *)0x0;
  local_270[0x1a] = (undefined4 *)0x0;
  local_270[0x1d] = (undefined4 *)0x0;
  local_270[0x1c] = (undefined4 *)0x0;
  local_270[0x1f] = (undefined4 *)0x0;
  local_270[0x1e] = (undefined4 *)0x0;
  local_270[0x21] = (undefined4 *)0x0;
  local_270[0x20] = (undefined4 *)0x0;
  local_270[0x23] = (undefined4 *)0x0;
  local_270[0x22] = (undefined4 *)0x0;
  local_270[0x25] = (undefined4 *)0x0;
  local_270[0x24] = (undefined4 *)0x0;
  local_270[0x27] = (undefined4 *)0x0;
  local_270[0x26] = (undefined4 *)0x0;
  local_270[0x29] = (undefined4 *)0x0;
  local_270[0x28] = (undefined4 *)0x0;
  local_270[0x2b] = (undefined4 *)0x0;
  local_270[0x2a] = (undefined4 *)0x0;
  local_270[0x2d] = (undefined4 *)0x0;
  local_270[0x2c] = (undefined4 *)0x0;
  local_270[0x2f] = (undefined4 *)0x0;
  local_270[0x2e] = (undefined4 *)0x0;
  local_270[0x31] = (undefined4 *)0x0;
  local_270[0x30] = (undefined4 *)0x0;
  local_270[0x33] = (undefined4 *)0x0;
  local_270[0x32] = (undefined4 *)0x0;
  local_270[0x35] = (undefined4 *)0x0;
  local_270[0x34] = (undefined4 *)0x0;
  local_270[0x37] = (undefined4 *)0x0;
  local_270[0x36] = (undefined4 *)0x0;
  local_270[0x39] = (undefined4 *)0x0;
  local_270[0x38] = (undefined4 *)0x0;
  local_270[0x3b] = (undefined4 *)0x0;
  local_270[0x3a] = (undefined4 *)0x0;
  local_270[0x3d] = (undefined4 *)0x0;
  local_270[0x3c] = (undefined4 *)0x0;
  local_270[0x3f] = (undefined4 *)0x0;
  local_270[0x3e] = (undefined4 *)0x0;
  puVar11 = local_270[0];
  while (local_270[0] = puVar11, local_48 != (undefined4 *)0x0) {
    puVar8 = (undefined4 *)param_2[1];
    if (puVar8 == (undefined4 *)0x0) {
      puVar8 = *(undefined4 **)(local_48 + 2);
    }
    else if (local_48 == puVar8) {
      puVar8 = (undefined4 *)0x0;
    }
    else {
      puVar8 = (undefined4 *)((long)puVar8 + (long)(int)local_48[2]);
    }
    *(undefined8 *)(local_48 + 2) = 0;
    if (puVar11 == (undefined4 *)0x0) {
      ppuVar7 = local_270;
    }
    else {
      lVar6 = 0;
      puVar10 = local_48;
      do {
        ppuVar7 = &local_48;
        local_48 = (undefined4 *)0x0;
        local_64 = 0;
        do {
          while (iVar4 = (**(code **)(param_1 + 0x40))
                                   (param_1,&local_64,puVar10 + 4,*puVar10,puVar11 + 4,*puVar11),
                iVar4 < 1) {
            *ppuVar7 = puVar10;
            ppuVar7 = (undefined4 **)(puVar10 + 2);
            puVar10 = *ppuVar7;
            if (puVar10 == (undefined4 *)0x0) {
              *ppuVar7 = puVar11;
              goto LAB_0107a00c;
            }
          }
          *ppuVar7 = puVar11;
          ppuVar7 = (undefined4 **)(puVar11 + 2);
          puVar11 = *ppuVar7;
          local_64 = 0;
        } while (puVar11 != (undefined4 *)0x0);
        *ppuVar7 = puVar10;
LAB_0107a00c:
        local_270[lVar6] = (undefined4 *)0x0;
        lVar6 = lVar6 + 1;
        puVar11 = local_270[lVar6];
        puVar10 = local_48;
      } while (puVar11 != (undefined4 *)0x0);
      ppuVar7 = local_270 + lVar6;
    }
    *ppuVar7 = local_48;
    local_48 = puVar8;
    puVar11 = local_270[0];
  }
  lVar6 = 0;
  puVar11 = (undefined4 *)0x0;
  do {
    puVar8 = local_270[lVar6];
    if (puVar8 != (undefined4 *)0x0) {
      if (puVar11 == (undefined4 *)0x0) {
        puVar11 = puVar8;
      }
      else {
        ppuVar7 = &local_48;
        local_48 = (undefined4 *)0x0;
        local_64 = 0;
        do {
          while (iVar4 = (**(code **)(param_1 + 0x40))
                                   (param_1,&local_64,puVar11 + 4,*puVar11,puVar8 + 4,*puVar8),
                iVar4 < 1) {
            *ppuVar7 = puVar11;
            ppuVar7 = (undefined4 **)(puVar11 + 2);
            puVar11 = *ppuVar7;
            if (puVar11 == (undefined4 *)0x0) {
              *ppuVar7 = puVar8;
              goto LAB_0107a0bc;
            }
          }
          *ppuVar7 = puVar8;
          ppuVar7 = (undefined4 **)(puVar8 + 2);
          puVar8 = *ppuVar7;
          local_64 = 0;
        } while (puVar8 != (undefined4 *)0x0);
        *ppuVar7 = puVar11;
LAB_0107a0bc:
        puVar11 = local_48;
      }
    }
    lVar6 = lVar6 + 1;
    if (lVar6 == 0x40) {
      *param_2 = puVar11;
      return *(undefined1 *)(*(long *)(param_1 + 0x18) + 0x13);
    }
  } while( true );
}

