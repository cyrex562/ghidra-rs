
undefined8 * FUN_140051ef0(int param_1)

{
  undefined8 *puVar1;
  ulonglong uVar2;
  int iVar3;
  
  FUN_140051fe0(0);
  if (param_1 < 10) {
    puVar1 = (undefined8 *)(&DAT_140070570)[param_1];
    if (puVar1 != (undefined8 *)0x0) {
      (&DAT_140070570)[param_1] = *puVar1;
      goto joined_r0x000140051fb3;
    }
    iVar3 = 1 << ((byte)param_1 & 0x1f);
    uVar2 = (ulonglong)(iVar3 - 1) * 4 + 0x27;
    if (0x120 < ((longlong)(PTR_DAT_14006f118 + -0x1400705f0) >> 3) + (uVar2 >> 3))
    goto LAB_140051f4a;
    puVar1 = (undefined8 *)PTR_DAT_14006f118;
    PTR_DAT_14006f118 = PTR_DAT_14006f118 + (uVar2 >> 3) * 8;
  }
  else {
    iVar3 = 1 << ((byte)param_1 & 0x1f);
    uVar2 = (ulonglong)(iVar3 - 1) * 4 + 0x27;
LAB_140051f4a:
    puVar1 = malloc(uVar2 & 0xfffffffffffffff8);
    if (puVar1 == (undefined8 *)0x0) {
      return (undefined8 *)0x0;
    }
  }
  *(int *)(puVar1 + 1) = param_1;
  *(int *)((longlong)puVar1 + 0xc) = iVar3;
joined_r0x000140051fb3:
  if (DAT_140070500 == 2) {
    LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
  }
  puVar1[2] = 0;
  return puVar1;
}

