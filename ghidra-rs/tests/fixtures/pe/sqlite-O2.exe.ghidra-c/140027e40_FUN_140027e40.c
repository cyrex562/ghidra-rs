
uint FUN_140027e40(longlong param_1,longlong *param_2,uint *param_3,uint param_4,int param_5)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  undefined8 uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint *puVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong *plVar12;
  bool bVar13;
  uint local_4c;
  longlong *local_48;
  
  puVar2 = *(undefined8 **)(param_1 + 0x110);
  plVar12 = *(longlong **)(param_1 + 0x50 + (ulonglong)(param_4 == 0) * 8);
  uVar6 = (**(code **)(*plVar12 + 0x10))(plVar12,&local_48,4,*param_2);
  if (uVar6 != 0) {
    return uVar6;
  }
  uVar6 = (**(code **)(*plVar12 + 0x10))
                    (plVar12,puVar2,*(undefined4 *)(param_1 + 0xc0),*param_2 + 4);
  if (uVar6 != 0) {
    return uVar6;
  }
  uVar6 = (uint)local_48 >> 0x18 | ((uint)local_48 & 0xff0000) >> 8 | ((uint)local_48 & 0xff00) << 8
          | (uint)local_48 << 0x18;
  lVar1 = *param_2 + (ulonglong)param_4 * 4 + *(longlong *)(param_1 + 0xc0);
  *param_2 = lVar1 + 4;
  if (uVar6 == 0) {
    return 0x65;
  }
  uVar11 = *(ulonglong *)(param_1 + 0xc0);
  if (((longlong)(int)DAT_14011ca20 | uVar11) >> 0x20 == 0) {
    iVar7 = (int)((ulonglong)DAT_14011ca20 / (uVar11 & 0xffffffff));
  }
  else {
    iVar7 = (int)((longlong)(int)DAT_14011ca20 / (longlong)uVar11);
  }
  if (uVar6 == iVar7 + 1U) {
    return 0x65;
  }
  if (*(uint *)(param_1 + 0x20) < uVar6) {
    return 0;
  }
  if ((param_3 != (uint *)0x0) && (uVar11 = (ulonglong)(uVar6 - 1), uVar6 - 1 < *param_3)) {
    puVar9 = param_3;
    do {
      uVar8 = puVar9[2];
      uVar10 = (uint)uVar11;
      if (uVar8 == 0) {
        if (*puVar9 < 0xf81) {
          if ((*(byte *)((longlong)puVar9 + (ulonglong)(uVar10 >> 3) + 0x10) >> (uVar10 & 7) & 1) !=
              0) {
            return 0;
          }
        }
        else {
          uVar11 = (ulonglong)(uVar10 % 0x7c);
          uVar8 = puVar9[uVar11 + 4];
          if (uVar8 != 0) {
            do {
              if (uVar8 == uVar10 + 1) {
                return 0;
              }
              uVar8 = (int)uVar11 + 1;
              if (uVar8 == 0x7c) {
                uVar8 = 0;
              }
              uVar11 = (ulonglong)uVar8;
              uVar8 = puVar9[uVar11 + 4];
            } while (uVar8 != 0);
          }
        }
        break;
      }
      uVar4 = uVar11 / uVar8;
      uVar11 = uVar11 % (ulonglong)uVar8;
      puVar9 = *(uint **)(puVar9 + uVar4 * 2 + 4);
    } while (puVar9 != (uint *)0x0);
  }
  if (param_4 != 0) {
    uVar8 = FUN_1400287e0(plVar12,lVar1,&local_4c);
    if (uVar8 != 0) {
      return uVar8;
    }
    if (param_5 == 0) {
      uVar8 = *(uint *)(param_1 + 0x38);
      uVar10 = *(int *)(param_1 + 0xc0) - 200;
      if (0 < (int)uVar10) {
        uVar11 = (ulonglong)uVar10 + 200;
        do {
          uVar8 = uVar8 + *(byte *)((longlong)puVar2 + (uVar11 - 200));
          uVar11 = uVar11 - 200;
        } while (200 < uVar11);
      }
      if (uVar8 != local_4c) {
        return 0x65;
      }
    }
  }
  if ((param_3 != (uint *)0x0) && (uVar8 = FUN_140023c70(param_3,uVar6), uVar8 != 0)) {
    return uVar8;
  }
  if ((uVar6 == 1) && (*(ushort *)(param_1 + 0xb2) != (ushort)*(byte *)((longlong)puVar2 + 0x14))) {
    *(ushort *)(param_1 + 0xb2) = (ushort)*(byte *)((longlong)puVar2 + 0x14);
  }
  if (*(longlong *)(param_1 + 0x120) == 0) {
    local_48 = FUN_1400264c0(param_1,(ulonglong)uVar6);
    if (param_4 != 0) goto LAB_140028049;
    if (local_48 == (longlong *)0x0) {
      bVar13 = true;
      plVar12 = (longlong *)0x0;
    }
    else {
      bVar13 = (*(byte *)((longlong)local_48 + 0x34) & 8) == 0;
      plVar12 = local_48;
    }
  }
  else {
    local_48 = (longlong *)0x0;
    if (param_4 == 0) {
      bVar13 = true;
      plVar12 = (longlong *)0x0;
    }
    else {
LAB_140028049:
      bVar13 = true;
      plVar12 = local_48;
      if (*(char *)(param_1 + 0xb) == '\0') {
        bVar13 = *param_2 <= *(longlong *)(param_1 + 0x68);
      }
    }
  }
  lVar1 = **(longlong **)(param_1 + 0x48);
  if (lVar1 != 0) {
    if (*(byte *)(param_1 + 0x15) < 4) {
      bVar13 = (bool)(*(byte *)(param_1 + 0x15) == 0 & bVar13);
    }
    if (bVar13) {
      uVar8 = (**(code **)(lVar1 + 0x18))
                        (*(longlong **)(param_1 + 0x48),puVar2,*(longlong *)(param_1 + 0xc0),
                         (ulonglong)(uVar6 - 1) * *(longlong *)(param_1 + 0xc0));
      if (*(uint *)(param_1 + 0x28) < uVar6) {
        *(uint *)(param_1 + 0x28) = uVar6;
      }
      if (*(longlong *)(param_1 + 0x70) != 0) {
        FUN_140025c40(*(longlong *)(param_1 + 0x70),uVar6,(longlong)puVar2);
      }
      goto LAB_14002815b;
    }
  }
  uVar8 = 0;
  if ((param_4 == 0) && (plVar12 == (longlong *)0x0)) {
    *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) | 2;
    uVar8 = (**(code **)(param_1 + 0x108))(param_1,uVar6,&local_48,1);
    *(byte *)(param_1 + 0x19) = *(byte *)(param_1 + 0x19) & 0xfd;
    if (uVar8 != 0) {
      return uVar8;
    }
    FUN_140028820((longlong)local_48);
    uVar8 = 0;
    plVar12 = local_48;
  }
LAB_14002815b:
  if (plVar12 != (longlong *)0x0) {
    puVar3 = (undefined8 *)plVar12[1];
    FUN_1400d2d90(puVar3,puVar2,*(ulonglong *)(param_1 + 0xc0));
    (**(code **)(param_1 + 0x100))(local_48);
    if (uVar6 == 1) {
      uVar5 = puVar3[4];
      *(undefined8 *)(param_1 + 0x88) = puVar3[3];
      *(undefined8 *)(param_1 + 0x90) = uVar5;
    }
    FUN_1400208a0(local_48);
  }
  return uVar8;
}

