
void FUN_1400b0a30(undefined **param_1,undefined8 *param_2,char *param_3,undefined4 param_4)

{
  undefined *puVar1;
  undefined8 *puVar2;
  char *pcVar3;
  undefined8 *puVar4;
  longlong lVar5;
  undefined8 *puVar6;
  byte *pbVar7;
  longlong *plVar8;
  undefined *puVar9;
  ulonglong uVar10;
  longlong lVar11;
  byte local_80 [4];
  undefined4 local_7c;
  undefined4 local_78;
  undefined8 local_74;
  undefined8 local_68;
  undefined **local_58;
  char *local_50;
  undefined4 local_44;
  
  puVar1 = *param_1;
  local_44 = param_4;
  if (param_2[0xc] == 0) {
    lVar11 = -0x8000;
    if (param_3 == (char *)0x0) goto LAB_1400b0aba;
LAB_1400b0a95:
    pcVar3 = FUN_14007fd20((longlong)puVar1,param_3,0,(undefined8 *)0x0);
    puVar9 = *param_1;
  }
  else {
    plVar8 = (longlong *)(*(longlong *)(puVar1 + 0x20) + 0x18);
    lVar11 = -0x100000000;
    do {
      lVar11 = lVar11 + 0x100000000;
      lVar5 = *plVar8;
      plVar8 = plVar8 + 4;
    } while (lVar5 != param_2[0xc]);
    lVar11 = lVar11 >> 0x20;
    if (param_3 != (char *)0x0) goto LAB_1400b0a95;
LAB_1400b0aba:
    pcVar3 = (char *)0x0;
    puVar9 = puVar1;
  }
  puVar4 = FUN_14001cfd0((longlong)puVar9,0x78);
  if (puVar4 == (undefined8 *)0x0) goto LAB_1400b0bc7;
  *puVar4 = 0x100000001;
  puVar4[9] = 0;
  puVar4[10] = 0;
  puVar4[1] = 0;
  puVar4[2] = 0;
  puVar4[3] = 0;
  puVar4[4] = 0;
  puVar4[5] = 0;
  puVar4[6] = 0;
  puVar4[7] = 0;
  puVar4[8] = 0;
  puVar4[0xb] = 0;
  puVar4[0xc] = 0;
  puVar4[0xd] = 0;
  puVar4[0xe] = 0;
  *(undefined4 *)((longlong)puVar4 + 0x4c) = 0xffffffff;
  puVar4[2] = 0;
  puVar4[3] = 0;
  puVar2 = (undefined8 *)*param_2;
  local_58 = param_1;
  local_50 = pcVar3;
  if (puVar2 == (undefined8 *)0x0) {
LAB_1400b0b6a:
    puVar6 = (undefined8 *)0x0;
  }
  else {
    lVar5 = FUN_1400d1d60((longlong)puVar2);
    uVar10 = lVar5 + 1;
    if (puVar1 == (undefined *)0x0) {
      puVar6 = (undefined8 *)FUN_140002c10(uVar10);
    }
    else {
      puVar6 = FUN_14001cfd0((longlong)puVar1,uVar10);
    }
    if (puVar6 == (undefined8 *)0x0) goto LAB_1400b0b6a;
    FUN_1400d2d90(puVar6,puVar2,uVar10);
  }
  puVar4[3] = puVar6;
  puVar2 = *(undefined8 **)(*(longlong *)(puVar1 + 0x20) + lVar11 * 0x20);
  if (puVar2 == (undefined8 *)0x0) {
LAB_1400b0bb8:
    puVar6 = (undefined8 *)0x0;
  }
  else {
    lVar11 = FUN_1400d1d60((longlong)puVar2);
    puVar6 = FUN_14001cfd0((longlong)puVar1,lVar11 + 1U);
    if (puVar6 == (undefined8 *)0x0) goto LAB_1400b0bb8;
    FUN_1400d2d90(puVar6,puVar2,lVar11 + 1U);
  }
  puVar4[2] = puVar6;
  pcVar3 = local_50;
  param_1 = local_58;
LAB_1400b0bc7:
  pbVar7 = (byte *)FUN_140061fe0((longlong *)param_1,(undefined8 *)0x0,puVar4,pcVar3,0,0,0,0x20000,0
                                );
  local_80[0] = 0xc;
  local_7c = local_44;
  local_78 = 0;
  local_68 = 0;
  local_74 = 0;
  FUN_14005fa20(param_1,pbVar7,local_80,(ulonglong)pcVar3);
  if (pbVar7 == (byte *)0x0) {
    return;
  }
  FUN_140050200((longlong)puVar1,(undefined8 *)pbVar7,1);
  return;
}

