
void FUN_1400a1240(undefined8 *param_1)

{
  undefined8 *puVar1;
  undefined4 *puVar2;
  longlong lVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  undefined8 uVar7;
  int iVar8;
  
  puVar1 = (undefined8 *)param_1[0xc];
  do {
    if (puVar1 == (undefined8 *)0x0) {
      return;
    }
    param_1[0xc] = *puVar1;
    puVar2 = (undefined4 *)puVar1[1];
    *(undefined8 *)(puVar2 + 0x10) = puVar1[10];
    uVar7 = puVar1[9];
    *(undefined8 *)(puVar2 + 0xc) = puVar1[8];
    *(undefined8 *)(puVar2 + 0xe) = uVar7;
    uVar7 = puVar1[7];
    *(undefined8 *)(puVar2 + 8) = puVar1[6];
    *(undefined8 *)(puVar2 + 10) = uVar7;
    uVar7 = puVar1[5];
    *(undefined8 *)(puVar2 + 4) = puVar1[4];
    *(undefined8 *)(puVar2 + 6) = uVar7;
    uVar4 = *(undefined4 *)((longlong)puVar1 + 0x14);
    uVar5 = *(undefined4 *)(puVar1 + 3);
    uVar6 = *(undefined4 *)((longlong)puVar1 + 0x1c);
    *puVar2 = *(undefined4 *)(puVar1 + 2);
    puVar2[1] = uVar4;
    puVar2[2] = uVar5;
    puVar2[3] = uVar6;
    lVar3 = *(longlong *)*param_1;
    if (lVar3 == 0) {
LAB_1400a12e0:
      if (DAT_14011ca28 != 0) {
        iVar8 = (*DAT_14011ca60)(puVar1);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar1);
    }
    else if (*(longlong *)(lVar3 + 0x300) == 0) {
      if (*(undefined8 **)(lVar3 + 0x1f0) <= puVar1) goto LAB_1400a12e0;
      if (puVar1 < *(undefined8 **)(lVar3 + 0x1e0)) {
        if (puVar1 < *(undefined8 **)(lVar3 + 0x1e8)) goto LAB_1400a12e0;
        *puVar1 = *(undefined8 *)(lVar3 + 0x1c8);
        *(undefined8 **)(lVar3 + 0x1c8) = puVar1;
      }
      else {
        *puVar1 = *(undefined8 *)(lVar3 + 0x1d8);
        *(undefined8 **)(lVar3 + 0x1d8) = puVar1;
      }
    }
    else {
      FUN_14001cf80(lVar3,(ulonglong)puVar1);
    }
    puVar1 = (undefined8 *)param_1[0xc];
  } while( true );
}

