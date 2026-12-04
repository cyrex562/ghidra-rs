
undefined8 * FUN_140052bb0(ulonglong param_1,int *param_2,int *param_3)

{
  uint *puVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  undefined8 *puVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  
  FUN_140051fe0(0);
  if (DAT_140070578 == (undefined8 *)0x0) {
    if (((longlong)(PTR_DAT_14006f118 + -0x1400705f0) >> 3) + 5U < 0x121) {
      puVar5 = (undefined8 *)PTR_DAT_14006f118;
      PTR_DAT_14006f118 = PTR_DAT_14006f118 + 0x28;
    }
    else {
      puVar5 = malloc(0x28);
      if (puVar5 == (undefined8 *)0x0) {
        return (undefined8 *)0x0;
      }
    }
    puVar5[1] = 0x200000001;
  }
  else {
    puVar5 = DAT_140070578;
    DAT_140070578 = (undefined8 *)*DAT_140070578;
  }
  if (DAT_140070500 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
  }
  *(undefined4 *)(puVar5 + 2) = 0;
  uVar8 = (uint)(param_1 >> 0x20);
  uVar6 = uVar8 & 0xfffff;
  uVar3 = uVar8 >> 0x14 & 0x7ff;
  uVar8 = uVar6 + 0x100000;
  if (uVar3 == 0) {
    uVar8 = uVar6;
  }
  uVar6 = (uint)param_1;
  if (uVar6 == 0) {
    uVar7 = 0;
    for (uVar6 = uVar8; (uVar6 & 1) == 0; uVar6 = uVar6 >> 1 | 0x80000000) {
      uVar7 = uVar7 + 1;
    }
    *(uint *)(puVar5 + 3) = uVar8 >> ((byte)uVar7 & 0x1f);
    *(undefined4 *)((longlong)puVar5 + 0x14) = 1;
    uVar7 = uVar7 | 0x20;
    uVar8 = 1;
  }
  else {
    uVar7 = 0;
    for (uVar10 = uVar6; (uVar10 & 1) == 0; uVar10 = uVar10 >> 1 | 0x80000000) {
      uVar7 = uVar7 + 1;
    }
    uVar10 = uVar8 >> ((byte)uVar7 & 0x1f);
    if (uVar7 != 0) {
      bVar2 = (byte)uVar7 & 0x1f;
      param_1 = (ulonglong)(uVar6 >> bVar2 | uVar8 << 0x20 - bVar2);
    }
    *(int *)(puVar5 + 3) = (int)param_1;
    *(uint *)((longlong)puVar5 + 0x1c) = uVar10;
    uVar8 = 2 - (uVar10 == 0);
    *(uint *)((longlong)puVar5 + 0x14) = uVar8;
  }
  if (uVar3 == 0) {
    iVar4 = uVar7 - 0x432;
    puVar1 = (uint *)((longlong)puVar5 + (ulonglong)uVar8 * 4 + 0x14);
    uVar3 = 0x1f;
    if (*puVar1 != 0) {
      for (; *puVar1 >> uVar3 == 0; uVar3 = uVar3 - 1) {
      }
    }
    iVar9 = uVar8 * 0x20 - (uVar3 ^ 0x1f);
  }
  else {
    iVar4 = uVar3 + uVar7 + -0x433;
    iVar9 = 0x35 - uVar7;
  }
  *param_2 = iVar4;
  *param_3 = iVar9;
  return puVar5;
}

