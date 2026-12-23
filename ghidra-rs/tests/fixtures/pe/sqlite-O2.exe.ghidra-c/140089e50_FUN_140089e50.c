
void FUN_140089e50(undefined8 *param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  int *piVar1;
  ulonglong *puVar2;
  undefined8 *puVar3;
  int iVar4;
  undefined8 *puVar5;
  int *piVar6;
  undefined7 uVar7;
  int iVar8;
  
  uVar7 = (undefined7)((ulonglong)param_4 >> 8);
  if (-1 < (char)*(uint *)(param_2 + 4)) {
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x80;
    piVar1 = *(int **)(param_2 + 0x28);
    iVar4 = *piVar1;
    if (0 < iVar4) {
      puVar2 = (ulonglong *)*param_1;
      piVar6 = piVar1 + 2;
      iVar8 = 0;
      do {
        if (((*(byte *)(*(longlong *)(piVar6 + 8) + 0x31) & 0x40) != 0) &&
           (puVar3 = *(undefined8 **)(piVar6 + 10),
           *(undefined8 **)(piVar6 + 10) != (undefined8 *)0x0)) {
          do {
            puVar5 = puVar3;
            puVar3 = (undefined8 *)puVar5[10];
          } while (puVar3 != (undefined8 *)0x0);
          FUN_140089760(puVar2,*(longlong *)(piVar6 + 8),puVar5,CONCAT71(uVar7,0x40));
          iVar4 = *piVar1;
        }
        iVar8 = iVar8 + 1;
        piVar6 = piVar6 + 0x1c;
      } while (iVar8 < iVar4);
    }
  }
  return;
}

