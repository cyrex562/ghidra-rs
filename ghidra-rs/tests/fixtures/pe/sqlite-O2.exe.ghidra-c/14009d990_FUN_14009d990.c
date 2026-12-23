
void FUN_14009d990(longlong *param_1,longlong param_2,longlong param_3,ushort param_4)

{
  byte bVar1;
  ushort uVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  longlong *plVar6;
  longlong *plVar7;
  uint uVar8;
  uint uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  bool bVar12;
  longlong local_d8 [13];
  longlong *local_70;
  longlong *local_68;
  longlong local_60;
  longlong *local_58;
  undefined8 local_50;
  uint local_48;
  ushort local_44;
  
  plVar6 = (longlong *)param_1[0x14];
  if ((longlong *)param_1[0x14] == (longlong *)0x0) {
    plVar6 = param_1;
  }
  if (*(char *)((longlong)plVar6 + 0x10b) != '\x02') {
    return;
  }
  lVar3 = *(longlong *)(param_3 + 0x50);
  uVar9 = *(uint *)(lVar3 + 0x28);
  if ((uVar9 & 0x2000) != 0) {
    return;
  }
  if ((param_4 & 0x20) != 0) {
    return;
  }
  bVar1 = *(byte *)(param_3 + 0x34);
  local_60 = *param_1;
  bVar12 = true;
  if (((uVar9 & 0x30) == 0) && (((uVar9 & 0x400) != 0 || (*(short *)(lVar3 + 0x18) == 0)))) {
    bVar12 = (param_4 & 3) != 0;
  }
  plVar6 = (longlong *)param_1[2];
  local_58 = local_d8;
  local_50 = 0x3b9aca0000000064;
  local_48 = 0;
  local_44 = 0x100;
  local_68 = param_1;
  FUN_1400058e0();
  if ((uVar9 & 0x500) == 0) {
    if ((((*(byte *)(*(longlong *)(param_2 + (ulonglong)bVar1 * 0x70 + 0x28) + 0x30) & 0x80) == 0)
        || ((*(uint *)(*(longlong *)(lVar3 + 0x20) + 100) & 3) != 2)) || (bVar12)) {
      if (local_48 + 7 < (uint)local_50) {
        *(undefined4 *)((longlong)local_58 + (ulonglong)local_48 + 3) = 0x20474e49;
        *(undefined4 *)((longlong)local_58 + (ulonglong)local_48) = 0x49535520;
        local_48 = local_48 + 7;
      }
      else {
        FUN_140005af0(&local_60,(undefined8 *)" USING ",7);
      }
      FUN_1400058e0();
      lVar4 = *(longlong *)(lVar3 + 0x20);
      uVar2 = *(ushort *)(lVar3 + 0x18);
      uVar10 = (ulonglong)uVar2;
      if ((uVar10 != 0) || ((*(byte *)(lVar3 + 0x28) & 0x30) != 0)) {
        if (local_48 + 2 < (uint)local_50) {
          *(undefined2 *)((longlong)local_58 + (ulonglong)local_48) = 0x2820;
          local_48 = local_48 + 2;
        }
        else {
          FUN_140005af0(&local_60,(undefined8 *)&DAT_140105d05,2);
        }
        if (uVar10 == 0) {
          uVar9 = 0;
        }
        else {
          FUN_1400058e0();
          uVar9 = 1;
          if (uVar2 != 1) {
            uVar11 = 1;
            local_70 = plVar6;
            do {
              if (local_48 + 5 < (uint)local_50) {
                *(undefined1 *)((longlong)local_58 + (ulonglong)local_48 + 4) = 0x20;
                *(undefined4 *)((longlong)local_58 + (ulonglong)local_48) = 0x444e4120;
                local_48 = local_48 + 5;
              }
              else {
                FUN_140005af0(&local_60,(undefined8 *)" AND ",5);
              }
              FUN_1400058e0();
              uVar11 = uVar11 + 1;
            } while (uVar10 != uVar11);
            plVar6 = local_70;
            uVar9 = (uint)uVar2;
          }
        }
        uVar8 = *(uint *)(lVar3 + 0x28);
        uVar5 = uVar9;
        if ((uVar8 & 0x20) != 0) {
          FUN_1400a9000(&local_60,lVar4,(uint)*(ushort *)(lVar3 + 0x1a),uVar9,uVar9,
                        (undefined8 *)&DAT_140105cc0);
          uVar8 = *(uint *)(lVar3 + 0x28);
          uVar5 = 1;
        }
        if ((uVar8 & 0x10) != 0) {
          FUN_1400a9000(&local_60,lVar4,(uint)*(ushort *)(lVar3 + 0x1c),uVar9,uVar5,
                        (undefined8 *)&DAT_140105cc2);
        }
        if (local_48 + 1 < (uint)local_50) {
          *(undefined1 *)((longlong)local_58 + (ulonglong)local_48) = 0x29;
          local_48 = local_48 + 1;
        }
        else {
          FUN_140005af0(&local_60,(undefined8 *)&DAT_1400fe95d,1);
        }
      }
    }
  }
  else if (((uVar9 & 0x100) == 0) || ((uVar9 & 0xf) == 0)) {
    if ((uVar9 & 0x400) != 0) {
      FUN_1400058e0();
    }
  }
  else {
    FUN_1400058e0();
  }
  if (local_58 != (longlong *)0x0) {
    *(undefined1 *)((longlong)local_58 + (ulonglong)local_48) = 0;
    if ((local_50._4_4_ != 0) && ((local_44 & 0x400) == 0)) {
      plVar7 = FUN_14001d270(&local_60);
      goto LAB_14009ddfa;
    }
  }
  plVar7 = local_58;
LAB_14009ddfa:
  FUN_140073cc0(plVar6,0xb4,(int)plVar6[0x13],(int)local_68[0x23],0,plVar7,0xfffffff9);
  return;
}

