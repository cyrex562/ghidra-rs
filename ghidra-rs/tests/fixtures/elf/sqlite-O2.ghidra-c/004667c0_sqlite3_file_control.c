
undefined4 sqlite3_file_control(long param_1,long param_2,undefined4 param_3,uint *param_4)

{
  undefined4 uVar1;
  uint uVar2;
  long *plVar3;
  long *plVar4;
  long lVar5;
  undefined8 *puVar6;
  int iVar7;
  undefined4 uVar8;
  uint uVar9;
  undefined8 uVar10;
  
  if (param_2 == 0) {
    plVar3 = *(long **)(*(long *)(param_1 + 0x20) + 8);
  }
  else {
    iVar7 = sqlite3FindDbName();
    if (iVar7 < 0) {
      return 1;
    }
    plVar3 = *(long **)(*(long *)(param_1 + 0x20) + 8 + (long)iVar7 * 0x20);
  }
  if (plVar3 == (long *)0x0) {
    return 1;
  }
  plVar4 = (long *)plVar3[1];
  lVar5 = *plVar3;
  puVar6 = (undefined8 *)*plVar4;
  plVar4[1] = lVar5;
  plVar3 = (long *)puVar6[9];
  switch(param_3) {
  case 7:
    *(long **)param_4 = plVar3;
    return 0;
  default:
    uVar1 = *(undefined4 *)(param_1 + 0x288);
    if (*plVar3 == 0) {
      uVar8 = 0xc;
    }
    else {
      uVar8 = (**(code **)(*plVar3 + 0x50))(plVar3,param_3,param_4);
    }
    *(undefined4 *)(param_1 + 0x288) = uVar1;
    return uVar8;
  case 0x1b:
    uVar10 = *puVar6;
    break;
  case 0x1c:
    if (puVar6[0x24] == 0) {
      uVar10 = puVar6[10];
    }
    else {
      uVar10 = *(undefined8 *)(puVar6[0x24] + 0x10);
    }
    break;
  case 0x23:
    *param_4 = *(uint *)((long)puVar6 + 0x84);
    return 0;
  case 0x26:
    uVar9 = *(int *)((long)plVar4 + 0x34) - (int)plVar4[7];
    uVar2 = *param_4;
    if ((int)uVar9 < (int)(uint)*(byte *)((long)plVar4 + 0x26)) {
      uVar9 = (uint)*(byte *)((long)plVar4 + 0x26);
    }
    *param_4 = uVar9;
    if (uVar2 < 0x100) {
      sqlite3BtreeSetPageSize_isra_0(lVar5,plVar4,0,uVar2,0);
      return 0;
    }
    return 0;
  }
  *(undefined8 *)param_4 = uVar10;
  return 0;
}

