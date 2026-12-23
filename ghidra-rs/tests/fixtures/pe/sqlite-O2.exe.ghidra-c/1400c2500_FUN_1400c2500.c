
void FUN_1400c2500(ulonglong *param_1,longlong *param_2,longlong *param_3)

{
  undefined8 *puVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  longlong *plVar5;
  ulonglong *puVar6;
  uint uVar7;
  uint uVar8;
  
  if (param_2[0xc] == 0) {
    uVar7 = 0xffff8000;
  }
  else {
    plVar5 = (longlong *)(*(longlong *)(*param_1 + 0x20) + 0x18);
    uVar7 = 0xffffffff;
    do {
      uVar7 = uVar7 + 1;
      lVar4 = *plVar5;
      plVar5 = plVar5 + 4;
    } while (lVar4 != param_2[0xc]);
  }
  puVar6 = (ulonglong *)param_1[0x14];
  if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
    puVar6 = param_1;
  }
  uVar8 = 1 << ((byte)uVar7 & 0x1f);
  if (((*(uint *)((longlong)puVar6 + 0x74) >> (uVar7 & 0x1f) & 1) == 0) &&
     (*(uint *)((longlong)puVar6 + 0x74) = *(uint *)((longlong)puVar6 + 0x74) | uVar8, uVar7 == 1))
  {
    FUN_140020ab0((longlong *)puVar6);
  }
  *(uint *)(puVar6 + 0xe) = (uint)puVar6[0xe] | uVar8;
  iVar2 = *(int *)((longlong)param_1 + 0x34);
  *(int *)((longlong)param_1 + 0x34) = iVar2 + 3;
  plVar5 = param_3;
  if (param_3 == (longlong *)0x0) {
    plVar5 = param_2;
  }
  FUN_1400c2680((longlong *)param_1,uVar7,iVar2,*plVar5);
  FUN_1400c2ab0(param_1,param_2,param_3,iVar2,(int)param_1[7] + 1,*(int *)((longlong)param_1 + 0x34)
               );
  plVar5 = (longlong *)param_1[2];
  if (plVar5 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar5 = FUN_1400119b0((longlong *)param_1);
    if (plVar5 == (longlong *)0x0) {
      return;
    }
  }
  iVar2 = (int)plVar5[0x13];
  lVar4 = (longlong)iVar2;
  if (iVar2 < *(int *)((longlong)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar2 + 1;
    lVar3 = plVar5[0x12];
    *(undefined4 *)(lVar3 + lVar4 * 0x18) = 0x94;
    *(uint *)(lVar3 + 4 + lVar4 * 0x18) = uVar7;
    puVar1 = (undefined8 *)(lVar3 + 8 + lVar4 * 0x18);
    *puVar1 = 0;
    puVar1[1] = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar5,0x94,uVar7,0,0);
  }
  return;
}

