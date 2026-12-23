
undefined1 FUN_14004c220(longlong param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  int iVar2;
  longlong *plVar3;
  code *pcVar4;
  undefined4 **ppuVar5;
  undefined4 *puVar6;
  ulonglong uVar7;
  code *pcVar8;
  longlong lVar9;
  undefined4 *puVar10;
  undefined4 *puVar11;
  undefined4 *local_268 [65];
  undefined4 *local_60;
  undefined8 *local_58;
  undefined4 *local_50;
  undefined4 local_44;
  
  lVar9 = *(longlong *)(param_1 + 0x10);
  local_58 = param_2;
  if (*(longlong *)(param_1 + 0x18) == 0) {
    lVar9 = *(longlong *)(lVar9 + 0x28);
    uVar7 = (ulonglong)*(ushort *)(lVar9 + 6) * 0x38 + 0x50;
    if (*(longlong *)(lVar9 + 0x10) == 0) {
      plVar3 = (longlong *)FUN_140002c10(uVar7);
    }
    else {
      plVar3 = FUN_14001cfd0(*(longlong *)(lVar9 + 0x10),uVar7);
    }
    if (plVar3 == (longlong *)0x0) {
      *(undefined8 *)(param_1 + 0x18) = 0;
      return 7;
    }
    plVar3[1] = (longlong)(plVar3 + 3);
    *plVar3 = lVar9;
    *(longlong **)(param_1 + 0x18) = plVar3;
    lVar9 = *(longlong *)(param_1 + 0x10);
    *(undefined2 *)(plVar3 + 2) = *(undefined2 *)(*(longlong *)(lVar9 + 0x28) + 6);
    *(undefined1 *)((longlong)plVar3 + 0x13) = 0;
  }
  puVar6 = (undefined4 *)*local_58;
  pcVar8 = FUN_14004cdd0;
  if (*(char *)(lVar9 + 0x5c) == '\x02') {
    pcVar8 = FUN_14004cc00;
  }
  pcVar4 = FUN_14004ca80;
  if (*(char *)(lVar9 + 0x5c) != '\x01') {
    pcVar4 = pcVar8;
  }
  *(code **)(param_1 + 0x40) = pcVar4;
  FUN_1400d1de0((undefined1 (*) [16])local_268,0,0x200);
  if (puVar6 != (undefined4 *)0x0) {
    local_50 = puVar6;
    do {
      puVar6 = (undefined4 *)local_58[1];
      if (puVar6 == (undefined4 *)0x0) {
        puVar6 = *(undefined4 **)(local_50 + 2);
      }
      else if (local_50 == puVar6) {
        puVar6 = (undefined4 *)0x0;
      }
      else {
        puVar6 = (undefined4 *)((longlong)puVar6 + (longlong)(int)local_50[2]);
      }
      *(undefined8 *)(local_50 + 2) = 0;
      if (local_268[0] == (undefined4 *)0x0) {
        ppuVar5 = local_268;
      }
      else {
        lVar9 = 0;
        puVar10 = local_268[0];
        puVar11 = local_50;
        local_60 = puVar6;
        do {
          local_50 = (undefined4 *)0x0;
          ppuVar5 = &local_50;
          do {
            local_44 = 0;
            while (iVar2 = (**(code **)(param_1 + 0x40))
                                     (param_1,&local_44,puVar11 + 4,*puVar11,puVar10 + 4,*puVar10),
                  iVar2 < 1) {
              *ppuVar5 = puVar11;
              puVar1 = (undefined8 *)(puVar11 + 2);
              ppuVar5 = (undefined4 **)(puVar11 + 2);
              puVar11 = (undefined4 *)*puVar1;
              if ((undefined4 *)*puVar1 == (undefined4 *)0x0) {
                *ppuVar5 = puVar10;
                goto LAB_14004c403;
              }
            }
            *ppuVar5 = puVar10;
            puVar1 = (undefined8 *)(puVar10 + 2);
            ppuVar5 = (undefined4 **)(puVar10 + 2);
            local_44 = 0;
            puVar10 = (undefined4 *)*puVar1;
          } while ((undefined4 *)*puVar1 != (undefined4 *)0x0);
          *ppuVar5 = puVar11;
LAB_14004c403:
          local_268[lVar9] = (undefined4 *)0x0;
          puVar10 = local_268[lVar9 + 1];
          lVar9 = lVar9 + 1;
          puVar11 = local_50;
        } while (puVar10 != (undefined4 *)0x0);
        ppuVar5 = local_268 + lVar9;
        puVar6 = local_60;
      }
      *ppuVar5 = local_50;
      local_50 = puVar6;
    } while (puVar6 != (undefined4 *)0x0);
  }
  puVar6 = (undefined4 *)0x0;
  lVar9 = 0;
  do {
    puVar10 = local_268[lVar9];
    if (puVar10 != (undefined4 *)0x0) {
      if (puVar6 == (undefined4 *)0x0) {
        puVar6 = puVar10;
      }
      else {
        local_50 = (undefined4 *)0x0;
        ppuVar5 = &local_50;
        do {
          local_44 = 0;
          while (iVar2 = (**(code **)(param_1 + 0x40))
                                   (param_1,&local_44,puVar6 + 4,*puVar6,puVar10 + 4,*puVar10),
                iVar2 < 1) {
            *ppuVar5 = puVar6;
            puVar1 = (undefined8 *)(puVar6 + 2);
            ppuVar5 = (undefined4 **)(puVar6 + 2);
            puVar6 = (undefined4 *)*puVar1;
            if ((undefined4 *)*puVar1 == (undefined4 *)0x0) {
              *ppuVar5 = puVar10;
              goto LAB_14004c504;
            }
          }
          *ppuVar5 = puVar10;
          puVar1 = (undefined8 *)(puVar10 + 2);
          ppuVar5 = (undefined4 **)(puVar10 + 2);
          local_44 = 0;
          puVar10 = (undefined4 *)*puVar1;
        } while ((undefined4 *)*puVar1 != (undefined4 *)0x0);
        *ppuVar5 = puVar6;
LAB_14004c504:
        puVar6 = local_50;
      }
    }
    lVar9 = lVar9 + 1;
    if (lVar9 == 0x40) {
      *local_58 = puVar6;
      return *(undefined1 *)(*(longlong *)(param_1 + 0x18) + 0x13);
    }
  } while( true );
}

