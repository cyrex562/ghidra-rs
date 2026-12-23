
undefined8 FUN_140044a00(undefined8 *param_1,int param_2,longlong param_3)

{
  longlong *****ppppplVar1;
  longlong *****ppppplVar2;
  longlong *****ppppplVar3;
  undefined8 *puVar4;
  longlong ****pppplVar5;
  longlong *****ppppplVar6;
  longlong lVar7;
  longlong *plVar8;
  undefined8 *puVar9;
  longlong lVar10;
  undefined8 *puVar11;
  int iVar12;
  longlong local_70;
  longlong *****local_68;
  longlong *****local_60;
  longlong *****local_58;
  int local_44;
  
  if (param_2 == *(int *)((longlong)param_1 + 0x34)) goto LAB_140044c9b;
  ppppplVar2 = (longlong *****)param_1[2];
  if (ppppplVar2 != (longlong *****)0x0) {
    puVar11 = param_1 + 5;
    local_44 = param_2;
    if ((*(byte *)((longlong)param_1 + 0x32) & 1) == 0) {
      ppppplVar2 = (longlong *****)FUN_140051d10((longlong *)ppppplVar2);
    }
    puVar9 = (undefined8 *)*puVar11;
    if (puVar9 != (undefined8 *)0x0) {
      do {
        if (puVar9[2] == 0) {
          local_60 = (longlong *****)ppppplVar2[1];
          ppppplVar2[1] = (longlong ****)0x0;
          ppppplVar2[2] = (longlong ****)0x0;
          if (local_60 != (longlong *****)0x0) {
            iVar12 = 1;
            ppppplVar3 = ppppplVar2;
            do {
              ppppplVar2 = local_60;
              local_60 = (longlong *****)ppppplVar2[1];
              ppppplVar2[2] = (longlong ****)ppppplVar3;
              pppplVar5 = (longlong ****)FUN_140051f20((longlong *)&local_60,iVar12);
              ppppplVar2[1] = pppplVar5;
              iVar12 = iVar12 + 1;
              ppppplVar3 = ppppplVar2;
            } while (local_60 != (longlong *****)0x0);
          }
          goto LAB_140044c83;
        }
        puVar11 = puVar9 + 1;
        FUN_140051ec0(puVar9[2],(longlong *)&local_68,&local_70);
        puVar9[2] = 0;
        ppppplVar3 = local_68;
        ppppplVar6 = (longlong *****)&local_60;
        do {
          pppplVar5 = *ppppplVar3;
          ppppplVar1 = ppppplVar2;
          while( true ) {
            ppppplVar2 = ppppplVar1;
            if ((longlong)pppplVar5 <= (longlong)*ppppplVar2) break;
            ppppplVar6[1] = (longlong ****)ppppplVar2;
            ppppplVar6 = ppppplVar2;
            ppppplVar1 = (longlong *****)ppppplVar2[1];
            if ((longlong *****)ppppplVar2[1] == (longlong *****)0x0) {
              ppppplVar2 = ppppplVar3;
              goto LAB_140044ae6;
            }
          }
          if ((longlong)pppplVar5 < (longlong)*ppppplVar2) {
            ppppplVar6[1] = (longlong ****)ppppplVar3;
            ppppplVar6 = ppppplVar3;
          }
          ppppplVar3 = (longlong *****)ppppplVar3[1];
        } while (ppppplVar3 != (longlong *****)0x0);
LAB_140044ae6:
        ppppplVar6[1] = (longlong ****)ppppplVar2;
        puVar9 = (undefined8 *)*puVar11;
        ppppplVar2 = local_58;
      } while (puVar9 != (undefined8 *)0x0);
    }
    if (*(short *)(param_1 + 6) == 0) {
      lVar7 = param_1[1];
      if (0x3f7 < *(ushort *)(lVar7 + 0x1a4)) {
        puVar4 = *(undefined8 **)(lVar7 + 0x1c8);
        if (puVar4 == (undefined8 *)0x0) {
          puVar4 = *(undefined8 **)(lVar7 + 0x1c0);
          if (puVar4 == (undefined8 *)0x0) {
            *(int *)(lVar7 + 0x1b8) = *(int *)(lVar7 + 0x1b8) + 1;
            goto LAB_140044bf5;
          }
          *(undefined8 *)(lVar7 + 0x1c0) = *puVar4;
          *(int *)(lVar7 + 0x1b0) = *(int *)(lVar7 + 0x1b0) + 1;
        }
        else {
          *(undefined8 *)(lVar7 + 0x1c8) = *puVar4;
          *(int *)(lVar7 + 0x1b0) = *(int *)(lVar7 + 0x1b0) + 1;
        }
LAB_140044c08:
        *puVar4 = *param_1;
        *param_1 = puVar4;
        puVar9 = puVar4 + 1;
        *(undefined2 *)(param_1 + 6) = 0x29;
        param_1[4] = puVar4 + 4;
        *puVar11 = puVar9;
        goto LAB_140044c27;
      }
      if (*(int *)(lVar7 + 0x1a0) == 0) {
        *(int *)(lVar7 + 0x1b4) = *(int *)(lVar7 + 0x1b4) + 1;
LAB_140044bf5:
        puVar4 = (undefined8 *)FUN_14001d200(lVar7,0x3f8);
        if (puVar4 != (undefined8 *)0x0) goto LAB_140044c08;
      }
      else if (*(char *)(lVar7 + 99) == '\0') goto LAB_140044bf5;
      *puVar11 = 0;
    }
    else {
      puVar9 = (undefined8 *)param_1[4];
      *(short *)(param_1 + 6) = *(short *)(param_1 + 6) + -1;
      param_1[4] = puVar9 + 3;
      *puVar11 = puVar9;
      if (puVar9 != (undefined8 *)0x0) {
LAB_140044c27:
        *puVar9 = 0;
        puVar9[1] = 0;
        local_60 = (longlong *****)ppppplVar2[1];
        ppppplVar2[1] = (longlong ****)0x0;
        ppppplVar2[2] = (longlong ****)0x0;
        if (local_60 != (longlong *****)0x0) {
          iVar12 = 1;
          ppppplVar3 = ppppplVar2;
          do {
            ppppplVar2 = local_60;
            local_60 = (longlong *****)ppppplVar2[1];
            ppppplVar2[2] = (longlong ****)ppppplVar3;
            pppplVar5 = (longlong ****)FUN_140051f20((longlong *)&local_60,iVar12);
            ppppplVar2[1] = pppplVar5;
            iVar12 = iVar12 + 1;
            ppppplVar3 = ppppplVar2;
          } while (local_60 != (longlong *****)0x0);
        }
LAB_140044c83:
        puVar9[2] = ppppplVar2;
      }
    }
    param_1[2] = 0;
    param_1[3] = 0;
    *(byte *)((longlong)param_1 + 0x32) = *(byte *)((longlong)param_1 + 0x32) | 1;
    param_2 = local_44;
  }
  *(int *)((longlong)param_1 + 0x34) = param_2;
LAB_140044c9b:
  lVar7 = param_1[5];
  do {
    if (lVar7 == 0) {
      return 0;
    }
    for (plVar8 = *(longlong **)(lVar7 + 0x10); plVar8 != (longlong *)0x0;
        plVar8 = *(longlong **)((longlong)plVar8 + lVar10)) {
      lVar10 = 8;
      if ((param_3 <= *plVar8) && (lVar10 = 0x10, *plVar8 <= param_3)) {
        return 1;
      }
    }
    lVar7 = *(longlong *)(lVar7 + 8);
  } while( true );
}

