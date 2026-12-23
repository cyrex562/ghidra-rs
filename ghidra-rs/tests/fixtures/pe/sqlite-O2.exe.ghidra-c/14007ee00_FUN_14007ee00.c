
undefined8 FUN_14007ee00(longlong param_1,undefined1 *param_2,int param_3)

{
  char cVar1;
  undefined8 *puVar2;
  undefined8 *puVar3;
  int *piVar4;
  char *pcVar5;
  undefined1 (*pauVar6) [16];
  undefined8 *puVar7;
  undefined8 *puVar8;
  longlong *plVar9;
  longlong local_80;
  code *local_78;
  code *local_70;
  undefined8 local_68;
  undefined8 *local_58;
  undefined8 *local_50;
  undefined8 local_48;
  
  puVar7 = &local_48;
  local_48 = 0;
  if (param_2 != (undefined1 *)0x0) {
    puVar8 = (undefined8 *)0x0;
    do {
      puVar2 = FUN_14001cfd0(param_1,0x80);
      if (puVar2 == (undefined8 *)0x0) {
        return local_48;
      }
      puVar3 = FUN_14007f0d0(param_1,*(int **)(param_2 + 0x20),param_3);
      puVar2[4] = puVar3;
      piVar4 = FUN_14007f310(param_1,*(int **)(param_2 + 0x28),param_3);
      puVar2[5] = piVar4;
      if (*(char **)(param_2 + 0x30) == (char *)0x0) {
        pcVar5 = (char *)0x0;
      }
      else {
        pcVar5 = FUN_14007fd20(param_1,*(char **)(param_2 + 0x30),param_3,(undefined8 *)0x0);
      }
      puVar2[6] = pcVar5;
      puVar3 = FUN_14007f0d0(param_1,*(int **)(param_2 + 0x38),param_3);
      puVar2[7] = puVar3;
      if (*(char **)(param_2 + 0x40) == (char *)0x0) {
        pcVar5 = (char *)0x0;
      }
      else {
        pcVar5 = FUN_14007fd20(param_1,*(char **)(param_2 + 0x40),param_3,(undefined8 *)0x0);
      }
      puVar2[8] = pcVar5;
      puVar3 = FUN_14007f0d0(param_1,*(int **)(param_2 + 0x48),param_3);
      puVar2[9] = puVar3;
      *(undefined1 *)puVar2 = *param_2;
      puVar2[0xb] = puVar8;
      puVar2[10] = 0;
      if (*(char **)(param_2 + 0x60) == (char *)0x0) {
        pcVar5 = (char *)0x0;
      }
      else {
        pcVar5 = FUN_14007fd20(param_1,*(char **)(param_2 + 0x60),param_3,(undefined8 *)0x0);
      }
      puVar2[0xc] = pcVar5;
      puVar2[1] = 0;
      *(uint *)((longlong)puVar2 + 4) = *(uint *)(param_2 + 4) & 0xffffffdf;
      *(undefined8 *)((longlong)puVar2 + 0x14) = 0xffffffffffffffff;
      *(undefined2 *)((longlong)puVar2 + 2) = *(undefined2 *)(param_2 + 2);
      pauVar6 = FUN_14007f610(param_1,*(int **)(param_2 + 0x68));
      puVar2[0xd] = pauVar6;
      puVar2[0xe] = 0;
      puVar8 = *(undefined8 **)(param_2 + 0x78);
      local_80 = 0;
      if (puVar8 != (undefined8 *)0x0) {
        plVar9 = &local_80;
        local_50 = puVar7;
        do {
          puVar7 = FUN_14007f8f0(param_1,0,puVar8);
          *plVar9 = (longlong)puVar7;
          if (puVar7 == (undefined8 *)0x0) break;
          plVar9 = puVar7 + 8;
          puVar8 = (undefined8 *)puVar8[8];
        } while (puVar8 != (undefined8 *)0x0);
        puVar7 = local_50;
      }
      puVar2[0xf] = local_80;
      cVar1 = *(char *)(param_1 + 99);
      if (*(longlong *)(param_2 + 0x70) != 0) {
        if (cVar1 != '\0') {
          *(undefined4 *)(puVar2 + 2) = *(undefined4 *)(param_2 + 0x10);
          goto LAB_14007f04d;
        }
        local_78 = FUN_14007fb70;
        local_70 = FUN_14007fba0;
        local_68 = 0;
        local_80 = 0;
        local_58 = puVar2;
        FUN_14007c190(&local_80,(longlong)puVar2);
        cVar1 = *(char *)(param_1 + 99);
      }
      *(undefined4 *)(puVar2 + 2) = *(undefined4 *)(param_2 + 0x10);
      if (cVar1 != '\0') {
LAB_14007f04d:
        puVar2[0xb] = 0;
        FUN_140050200(param_1,puVar2,1);
        return local_48;
      }
      *puVar7 = puVar2;
      puVar7 = puVar2 + 10;
      param_2 = *(undefined1 **)(param_2 + 0x50);
      puVar8 = puVar2;
    } while (param_2 != (undefined1 *)0x0);
  }
  return local_48;
}

