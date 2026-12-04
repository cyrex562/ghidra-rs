
undefined8
FUN_140053e80(undefined8 *param_1,uint *param_2,uint *param_3,undefined1 (*param_4) [16],int param_5
             ,int param_6,uint *param_7)

{
  int *piVar1;
  uint *puVar2;
  uint uVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  undefined8 *puVar7;
  undefined8 uVar8;
  int *piVar9;
  undefined8 *puVar10;
  int iVar11;
  longlong lVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  bool bVar16;
  undefined2 in_FPUControlWord;
  byte bVar17;
  uint local_50;
  uint local_4c;
  uint local_48;
  uint local_44;
  
  bVar17 = (byte)((ushort)in_FPUControlWord >> 8);
  puVar7 = FUN_140055600(*param_1,(int *)&local_48,(int *)&local_50);
  uVar5 = *param_2;
  local_50 = local_50 - uVar5;
  local_48 = local_48 + local_50;
  if ((int)local_50 < 1) {
    if (param_5 != 0) {
      uVar14 = 0;
      if ((int)local_50 < 0) {
        puVar7 = FUN_140055140(puVar7,-local_50);
      }
      local_44 = 0;
      goto LAB_140054077;
    }
    goto LAB_140054201;
  }
  local_4c = uVar5;
  if (uVar5 == 0x35) {
    uVar8 = 0;
    if ((param_5 == 0) || (bVar4 = true, param_2[3] != (0x2dU >> (bVar17 >> 1 & 6) & 3)))
    goto LAB_140054204;
  }
  else {
    bVar4 = true;
    if (param_6 != 1) {
      if (param_6 == 2) {
LAB_140053f61:
        bVar4 = false;
      }
      else {
        uVar5 = local_50 - 1;
        if (uVar5 == 0) {
          if (param_5 == 0) goto LAB_140054201;
          if ((*(byte *)(puVar7 + 3) & 2) != 0) goto LAB_140053f61;
        }
        else if ((*(uint *)((longlong)puVar7 + (ulonglong)(uVar5 >> 5) * 4 + 0x18) >> (uVar5 & 0x1f)
                 & 1) != 0) goto LAB_140053f61;
      }
    }
  }
  uVar8 = FUN_140055ae0((longlong)puVar7,local_50);
  local_44 = (uint)uVar8;
  bVar16 = local_44 != 0;
  FUN_140056890((longlong)puVar7,local_50);
  uVar5 = local_4c;
  if (bVar4) {
    uVar14 = (uint)bVar16 << 4;
  }
  else {
    piVar9 = (int *)(puVar7 + 3);
    iVar11 = *(int *)((longlong)puVar7 + 0x14);
    lVar12 = (longlong)iVar11;
    do {
      if (*piVar9 != -1) {
        *piVar9 = *piVar9 + 1;
        goto LAB_140054033;
      }
      *piVar9 = 0;
      piVar9 = piVar9 + 1;
    } while (piVar9 < (int *)((longlong)puVar7 + lVar12 * 4 + 0x18));
    puVar10 = puVar7;
    if (*(int *)((longlong)puVar7 + 0xc) <= iVar11) {
      puVar10 = FUN_140054940(*(int *)(puVar7 + 1) + 1);
      FUN_140012c40(puVar10 + 2,puVar7 + 2,(longlong)*(int *)((longlong)puVar7 + 0x14) * 4 + 8);
      FUN_140054ae0(puVar7);
      iVar11 = *(int *)((longlong)puVar10 + 0x14);
      lVar12 = (longlong)iVar11;
    }
    *(int *)((longlong)puVar10 + 0x14) = iVar11 + 1;
    *(undefined4 *)((longlong)puVar10 + lVar12 * 4 + 0x18) = 1;
    lVar12 = (longlong)(iVar11 + 1);
    puVar7 = puVar10;
LAB_140054033:
    uVar14 = 0x20;
    uVar13 = 0x20 - (uVar5 & 0x1f);
    if ((uVar5 & 0x1f) == 0) {
      uVar13 = 0;
    }
    puVar2 = (uint *)((longlong)puVar7 + lVar12 * 4 + 0x14);
    uVar15 = 0x1f;
    if (*puVar2 != 0) {
      for (; *puVar2 >> uVar15 == 0; uVar15 = uVar15 - 1) {
      }
    }
    if ((uVar15 ^ 0x1f) != uVar13) {
      if (local_44 == 0) {
        local_44 = *(uint *)(puVar7 + 3) & 1;
      }
      FUN_140056890((longlong)puVar7,1);
      local_48 = local_48 + 1;
    }
  }
LAB_140054077:
  uVar13 = param_2[1];
  uVar15 = uVar13 - local_48;
  if (uVar15 == 0 || (int)uVar13 < (int)local_48) {
    if ((int)param_2[2] < (int)local_48) {
      local_48 = param_2[2] + 1;
      *param_7 = 0xa3;
      piVar9 = _errno();
      *piVar9 = 0x22;
      *(undefined4 *)((longlong)puVar7 + 0x14) = 0;
      goto LAB_1400540d1;
    }
  }
  else {
    local_48 = uVar13;
    if (((int)uVar5 < (int)uVar15) || (param_2[4] != 0)) {
      *(undefined4 *)((longlong)puVar7 + 0x14) = 0;
      *param_7 = 0x50;
LAB_1400540d1:
      uVar14 = 0;
    }
    else {
      uVar13 = uVar15 - 1;
      uVar6 = local_44;
      if ((int)uVar15 < 2) {
        if (param_5 == 0 && local_44 == 0) goto LAB_140054201;
      }
      else {
        if (local_44 == 0) {
          uVar8 = FUN_140055ae0((longlong)puVar7,uVar13);
          uVar6 = (uint)uVar8;
        }
        if (param_5 == 0 && uVar6 == 0) {
LAB_140054201:
          uVar8 = 0;
          goto LAB_140054204;
        }
      }
      uVar3 = *(uint *)((longlong)puVar7 + (longlong)((int)uVar13 >> 5) * 4 + 0x18);
      local_4c = uVar5;
      local_44 = uVar6;
      FUN_140056890((longlong)puVar7,uVar15);
      uVar5 = local_4c;
      *param_7 = 2;
      if ((uVar3 >> (uVar13 & 0x1f) & 1) == 0) {
        if (local_44 != 0) {
          uVar14 = 0x50;
        }
      }
      else {
        piVar9 = (int *)(puVar7 + 3);
        iVar11 = *(int *)((longlong)puVar7 + 0x14);
        lVar12 = (longlong)iVar11;
        piVar1 = piVar9 + lVar12;
        do {
          if (*piVar9 != -1) {
            *piVar9 = *piVar9 + 1;
            uVar14 = 0x60;
            goto LAB_1400540d3;
          }
          *piVar9 = 0;
          piVar9 = piVar9 + 1;
        } while (piVar9 < piVar1);
        puVar10 = puVar7;
        if (*(int *)((longlong)puVar7 + 0xc) <= iVar11) {
          puVar10 = FUN_140054940(*(int *)(puVar7 + 1) + 1);
          FUN_140012c40(puVar10 + 2,puVar7 + 2,(longlong)*(int *)((longlong)puVar7 + 0x14) * 4 + 8);
          FUN_140054ae0(puVar7);
          iVar11 = *(int *)((longlong)puVar10 + 0x14);
          lVar12 = (longlong)iVar11;
        }
        *(int *)((longlong)puVar10 + 0x14) = iVar11 + 1;
        *(undefined4 *)((longlong)puVar10 + lVar12 * 4 + 0x18) = 1;
        uVar14 = 0x60;
        puVar7 = puVar10;
      }
    }
  }
LAB_1400540d3:
  *param_3 = local_48;
  FUN_1400559e0(param_4,uVar5,(longlong)puVar7);
  *param_7 = *param_7 | uVar14;
  uVar8 = 1;
LAB_140054204:
  FUN_140054ae0(puVar7);
  return uVar8;
}

