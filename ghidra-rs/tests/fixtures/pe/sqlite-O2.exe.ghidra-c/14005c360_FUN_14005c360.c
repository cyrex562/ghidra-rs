
undefined8 * FUN_14005c360(longlong *param_1,undefined1 param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  byte bVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  int iVar6;
  byte bVar7;
  
  puVar3 = FUN_14001cfd0(*param_1,(ulonglong)*(uint *)(param_3 + 1) + 0x49);
  if (puVar3 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  *(undefined1 *)puVar3 = param_2;
  *(undefined2 *)((longlong)puVar3 + 1) = 0;
  *(undefined4 *)((longlong)puVar3 + 4) = 0x800000;
  *(undefined8 *)((longlong)puVar3 + 0x2c) = 0xffff000000000000;
  puVar4 = puVar3 + 9;
  puVar3[2] = 0;
  puVar3[3] = 0;
  puVar3[4] = 0;
  puVar3[7] = 0;
  puVar3[8] = 0;
  puVar3[1] = puVar4;
  FUN_1400d2d90(puVar4,(undefined8 *)*param_3,(ulonglong)*(uint *)(param_3 + 1));
  *(undefined1 *)((longlong)puVar3 + (ulonglong)*(uint *)(param_3 + 1) + 0x48) = 0;
  bVar7 = *(byte *)(puVar3 + 9);
  if ((char)(&DAT_1400fd560)[bVar7] < '\0') {
    *(uint *)((longlong)puVar3 + 4) = (uint)(bVar7 == 0x22) << 6 | 0x4800000;
    bVar2 = 0x5d;
    if (bVar7 != 0x5b) {
      bVar2 = bVar7;
    }
    iVar6 = 1;
    uVar5 = 0;
    do {
      bVar7 = *(byte *)((longlong)puVar4 + (longlong)iVar6);
      if (bVar7 == bVar2) {
        if (*(byte *)((longlong)puVar3 + (longlong)iVar6 + 0x49) != bVar2) goto LAB_14005c45b;
        iVar6 = iVar6 + 1;
        bVar7 = bVar2;
      }
      *(byte *)((longlong)puVar4 + uVar5) = bVar7;
      uVar5 = uVar5 + 1;
      iVar6 = iVar6 + 1;
    } while( true );
  }
LAB_14005c462:
  *(undefined4 *)(puVar3 + 5) = 1;
  if ((3 < *(byte *)((longlong)param_1 + 0x10c)) || (*(byte *)((longlong)param_1 + 0x10c) == 2)) {
    if (*param_1 == 0) {
      puVar4 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar4 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar4 != (undefined8 *)0x0) {
      puVar4[1] = 0;
      puVar4[2] = 0;
      puVar4[3] = 0;
      *puVar4 = puVar3;
      uVar1 = param_3[1];
      puVar4[1] = *param_3;
      puVar4[2] = uVar1;
      puVar4[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar4;
    }
  }
  return puVar3;
LAB_14005c45b:
  *(undefined1 *)((longlong)puVar4 + (uVar5 & 0xffffffff)) = 0;
  goto LAB_14005c462;
}

