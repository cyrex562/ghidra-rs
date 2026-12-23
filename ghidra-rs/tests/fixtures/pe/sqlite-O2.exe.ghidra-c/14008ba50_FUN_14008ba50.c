
void FUN_14008ba50(longlong *param_1,int param_2,longlong param_3)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  uint uVar4;
  longlong *plVar5;
  longlong *plVar6;
  longlong *plVar7;
  ulonglong uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  longlong local_60;
  longlong *local_58;
  uint local_50;
  int local_4c;
  uint local_48;
  ushort local_44;
  
  puVar1 = *(undefined8 **)(param_3 + 0x18);
  local_60 = *param_1;
  local_4c = *(int *)(local_60 + 0x88);
  local_58 = (longlong *)0x0;
  local_50 = 0;
  local_48 = 0;
  local_44 = 0;
  if (*(longlong *)(param_3 + 0x50) == 0) {
    if (*(short *)(param_3 + 0x5e) != 0) {
      uVar12 = 0;
      do {
        puVar2 = *(undefined8 **)
                  (puVar1[1] + (longlong)*(short *)(*(longlong *)(param_3 + 8) + uVar12 * 2) * 0x18)
        ;
        if (uVar12 != 0) {
          if (local_48 + 2 < local_50) {
            *(undefined2 *)((longlong)local_58 + (ulonglong)local_48) = 0x202c;
            local_48 = local_48 + 2;
          }
          else {
            FUN_140005af0(&local_60,(undefined8 *)&DAT_140105631,2);
          }
        }
        puVar3 = (undefined8 *)*puVar1;
        if (puVar3 == (undefined8 *)0x0) {
          uVar9 = 0;
          uVar10 = local_50;
          uVar11 = local_48;
          if (local_50 <= local_48) goto LAB_14008bc9f;
        }
        else {
          uVar4 = FUN_1400d1d60((longlong)puVar3);
          uVar10 = local_50;
          uVar9 = uVar4 & 0x3fffffff;
          uVar8 = (ulonglong)local_48;
          uVar11 = uVar9 + local_48;
          if (uVar11 < local_50) {
            if (uVar9 == 0) {
              uVar11 = local_48;
            }
            else {
              local_48 = uVar11;
              FUN_1400d2d90((undefined8 *)(uVar8 + (longlong)local_58),puVar3,
                            (ulonglong)(uVar4 & 0x3fffffff));
            }
          }
          else {
LAB_14008bc9f:
            FUN_140005af0(&local_60,puVar3,uVar9);
            uVar10 = local_50;
            uVar11 = local_48;
          }
        }
        uVar9 = uVar11 + 1;
        if (uVar9 < uVar10) {
          *(undefined1 *)((longlong)local_58 + (ulonglong)uVar11) = 0x2e;
          local_48 = uVar9;
          if (puVar2 != (undefined8 *)0x0) goto LAB_14008bd0b;
LAB_14008bccd:
          uVar10 = 0;
          if (local_50 <= local_48) goto LAB_14008bbc0;
        }
        else {
          FUN_140005af0(&local_60,(undefined8 *)&DAT_1400fd2a1,1);
          if (puVar2 == (undefined8 *)0x0) goto LAB_14008bccd;
LAB_14008bd0b:
          uVar11 = FUN_1400d1d60((longlong)puVar2);
          uVar10 = uVar11 & 0x3fffffff;
          uVar8 = (ulonglong)local_48;
          if (local_48 + uVar10 < local_50) {
            if (uVar10 != 0) {
              local_48 = local_48 + uVar10;
              FUN_1400d2d90((undefined8 *)(uVar8 + (longlong)local_58),puVar2,
                            (ulonglong)(uVar11 & 0x3fffffff));
            }
          }
          else {
LAB_14008bbc0:
            FUN_140005af0(&local_60,puVar2,uVar10);
          }
        }
        uVar12 = uVar12 + 1;
      } while (uVar12 < *(ushort *)(param_3 + 0x5e));
    }
  }
  else {
    FUN_1400058e0();
  }
  if (((local_58 == (longlong *)0x0) ||
      (*(undefined1 *)((longlong)local_58 + (ulonglong)local_48) = 0, local_4c == 0)) ||
     ((local_44 & 0x400) != 0)) {
    plVar5 = local_58;
  }
  else {
    plVar5 = FUN_14001d270(&local_60);
  }
  uVar10 = *(uint *)(param_3 + 100);
  plVar6 = (longlong *)param_1[2];
  if (plVar6 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar6 = FUN_1400119b0(param_1);
  }
  if (param_2 == 2) {
    plVar7 = (longlong *)param_1[0x14];
    if ((longlong *)param_1[0x14] == (longlong *)0x0) {
      plVar7 = param_1;
    }
    *(undefined1 *)((longlong)plVar7 + 0x21) = 1;
  }
  FUN_140073cc0(plVar6,0x45,(uint)((uVar10 & 3) != 2) * 0x200 + 0x613,param_2,0,plVar5,0xfffffff9);
  if (0 < (longlong)(int)plVar6[0x13]) {
    *(undefined2 *)(plVar6[0x12] + -0x16 + (longlong)(int)plVar6[0x13] * 0x18) = 2;
  }
  return;
}

