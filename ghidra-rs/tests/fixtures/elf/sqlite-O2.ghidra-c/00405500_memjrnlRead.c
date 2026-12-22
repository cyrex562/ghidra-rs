
undefined8 memjrnlRead(long param_1,void *param_2,int param_3,long param_4)

{
  ulong uVar1;
  undefined8 uVar2;
  long lVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  undefined8 *puVar7;
  ulong uVar8;
  long lVar9;
  int iVar10;
  
  uVar8 = (ulong)param_3;
  uVar2 = 0x20a;
  lVar9 = uVar8 + param_4;
  if (lVar9 <= *(long *)(param_1 + 0x18)) {
    uVar1 = (ulong)*(int *)(param_1 + 8);
    if ((*(long *)(param_1 + 0x28) == param_4) && (param_4 != 0)) {
      puVar7 = *(undefined8 **)(param_1 + 0x30);
    }
    else {
      puVar7 = *(undefined8 **)(param_1 + 0x10);
      lVar3 = 0;
      while ((puVar7 != (undefined8 *)0x0 && (lVar3 = lVar3 + uVar1, lVar3 <= param_4))) {
        puVar7 = (undefined8 *)*puVar7;
      }
    }
    param_4 = param_4 % (long)uVar1;
    while( true ) {
      iVar4 = (int)uVar1 - (int)param_4;
      iVar5 = (int)uVar8;
      iVar10 = iVar4;
      if (iVar5 <= iVar4) {
        iVar10 = iVar5;
      }
      param_2 = memcpy(param_2,(void *)((long)puVar7 + (long)(int)param_4 + 8),(long)iVar10);
      uVar6 = iVar5 - iVar4;
      uVar8 = (ulong)uVar6;
      if ((int)uVar6 < 0) break;
      puVar7 = (undefined8 *)*puVar7;
      if (puVar7 == (undefined8 *)0x0) goto LAB_004055e0;
      if (uVar6 == 0) goto LAB_004055be;
      uVar1 = (ulong)*(uint *)(param_1 + 8);
      param_2 = (void *)((long)param_2 + (long)iVar10);
      param_4 = 0;
    }
    if (puVar7 == (undefined8 *)0x0) {
LAB_004055e0:
      *(undefined8 *)(param_1 + 0x30) = 0;
      *(undefined8 *)(param_1 + 0x28) = 0;
      return 0;
    }
LAB_004055be:
    *(long *)(param_1 + 0x28) = lVar9;
    uVar2 = 0;
    *(undefined8 **)(param_1 + 0x30) = puVar7;
  }
  return uVar2;
}

