
undefined8 FUN_1400afa90(ulonglong *param_1,ulonglong *param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined8 uVar10;
  ulonglong *puVar11;
  char *pcVar12;
  ulonglong local_78;
  code *pcStack_70;
  ulonglong local_68;
  ulonglong uStack_60;
  undefined8 local_58;
  ulonglong uStack_50;
  ulonglong local_48;
  ulonglong uStack_40;
  ulonglong local_38;
  
  uVar10 = 0;
  if ((char)*param_2 != ',') {
    local_78 = *param_1;
    uVar1 = param_1[5];
    uStack_50 = *(undefined8 *)(uVar1 + 0x38);
    local_58._0_6_ = CONCAT24(1,(undefined4)local_58);
    pcStack_70 = FUN_14009bb90;
    local_68 = 0;
    FUN_14007c080((longlong)&local_78,(longlong)param_2);
    uVar10 = 1;
    if (((local_58._4_2_ != 0) && ((*param_2 & 0x2000000100000000) != 0x2000000000000000)) &&
       (param_2[7] == 0)) {
      lVar2 = *(longlong *)*param_1;
      local_78 = local_78 & 0xffffffff00000000;
      uVar10 = FUN_14004f7b0(&DAT_1400ff6a3,(uint *)&local_78);
      puVar11 = FUN_14001cfd0(lVar2,(ulonglong)((int)uVar10 == 0) * 2 + 0x48);
      if (puVar11 != (ulonglong *)0x0) {
        *puVar11 = 0;
        puVar11[1] = 0;
        puVar11[6] = 0;
        puVar11[7] = 0;
        puVar11[4] = 0;
        puVar11[5] = 0;
        puVar11[2] = 0;
        puVar11[3] = 0;
        puVar11[8] = 0;
        *(char *)puVar11 = -0x66;
        ((char *)((longlong)puVar11 + 0x32))[0] = -1;
        ((char *)((longlong)puVar11 + 0x32))[1] = -1;
        if ((int)uVar10 == 0) {
          puVar11[1] = (ulonglong)(puVar11 + 9);
          *(undefined2 *)(puVar11 + 9) = 0x31;
        }
        else {
          *(uint *)((longlong)puVar11 + 4) = (uint)((int)local_78 == 0) * 0x10000000 + 0x10800400;
          *(int *)(puVar11 + 1) = (int)local_78;
        }
        *(undefined4 *)(puVar11 + 5) = 1;
        pcVar12 = *(char **)(uVar1 + 0x30);
        local_38 = puVar11[8];
        local_78 = *puVar11;
        pcStack_70 = (code *)puVar11[1];
        local_68 = puVar11[2];
        uStack_60 = puVar11[3];
        local_58 = puVar11[4];
        uStack_50 = puVar11[5];
        local_48 = puVar11[6];
        uStack_40 = puVar11[7];
        puVar11[8] = param_2[8];
        uVar3 = *param_2;
        uVar4 = param_2[1];
        uVar5 = param_2[2];
        uVar6 = param_2[3];
        uVar7 = param_2[4];
        uVar8 = param_2[5];
        uVar9 = param_2[7];
        puVar11[6] = param_2[6];
        puVar11[7] = uVar9;
        puVar11[4] = uVar7;
        puVar11[5] = uVar8;
        puVar11[2] = uVar5;
        puVar11[3] = uVar6;
        *puVar11 = uVar3;
        puVar11[1] = uVar4;
        param_2[8] = local_38;
        param_2[6] = local_48;
        param_2[7] = uStack_40;
        param_2[4] = local_58;
        param_2[5] = uStack_50;
        param_2[2] = local_68;
        param_2[3] = uStack_60;
        *param_2 = local_78;
        param_2[1] = (ulonglong)pcStack_70;
        pcVar12 = FUN_140068ef0((longlong *)*param_1,pcVar12,(char *)puVar11);
        *(char **)(uVar1 + 0x30) = pcVar12;
        *(undefined2 *)((longlong)param_1 + 0x24) = 1;
      }
      uVar10 = 1;
    }
  }
  return uVar10;
}

