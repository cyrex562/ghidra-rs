
void FUN_1400c23a0(ulonglong *param_1,uint param_2)

{
  undefined8 *puVar1;
  int iVar2;
  int iVar3;
  longlong lVar4;
  ulonglong uVar5;
  longlong *plVar6;
  longlong lVar7;
  ulonglong *puVar8;
  uint uVar9;
  
  puVar8 = (ulonglong *)param_1[0x14];
  if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
    puVar8 = param_1;
  }
  lVar7 = *(longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18 + (longlong)(int)param_2 * 0x20);
  uVar9 = 1 << ((byte)param_2 & 0x1f);
  if (((*(uint *)((longlong)puVar8 + 0x74) >> (param_2 & 0x1f) & 1) == 0) &&
     (*(uint *)((longlong)puVar8 + 0x74) = *(uint *)((longlong)puVar8 + 0x74) | uVar9, param_2 == 1)
     ) {
    FUN_140020ab0((longlong *)puVar8);
  }
  *(uint *)(puVar8 + 0xe) = (uint)puVar8[0xe] | uVar9;
  iVar2 = *(int *)((longlong)param_1 + 0x34);
  *(int *)((longlong)param_1 + 0x34) = iVar2 + 3;
  FUN_1400c2680((longlong *)param_1,param_2,iVar2,0);
  plVar6 = *(longlong **)(lVar7 + 0x10);
  if (plVar6 != (longlong *)0x0) {
    iVar3 = *(int *)((longlong)param_1 + 0x34);
    uVar5 = param_1[7];
    do {
      FUN_1400c2ab0(param_1,(undefined8 *)plVar6[2],(undefined8 *)0x0,iVar2,(int)uVar5 + 1,iVar3);
      plVar6 = (longlong *)*plVar6;
    } while (plVar6 != (longlong *)0x0);
  }
  plVar6 = (longlong *)param_1[2];
  if (plVar6 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar6 = FUN_1400119b0((longlong *)param_1);
    if (plVar6 == (longlong *)0x0) {
      return;
    }
  }
  iVar2 = (int)plVar6[0x13];
  lVar7 = (longlong)iVar2;
  if (iVar2 < *(int *)((longlong)plVar6 + 0x9c)) {
    *(int *)(plVar6 + 0x13) = iVar2 + 1;
    lVar4 = plVar6[0x12];
    *(undefined4 *)(lVar4 + lVar7 * 0x18) = 0x94;
    *(uint *)(lVar4 + 4 + lVar7 * 0x18) = param_2;
    puVar1 = (undefined8 *)(lVar4 + 8 + lVar7 * 0x18);
    *puVar1 = 0;
    puVar1[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar6,0x94,param_2,0,0);
  }
  return;
}

