
void sqlite3ExprListSetName_part_0(undefined8 *param_1,int *param_2,undefined8 *param_3,int param_4)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  
  iVar1 = *param_2;
  uVar5 = sqlite3DbStrNDup(*param_1,*param_3,*(undefined4 *)(param_3 + 1));
  param_2 = param_2 + (long)iVar1 * 6;
  *(undefined8 *)(param_2 + -2) = uVar5;
  if (param_4 != 0) {
    sqlite3Dequote();
    if ((1 < *(byte *)((long)param_1 + 0x10c)) && (*(byte *)((long)param_1 + 0x10c) != 3)) {
      uVar5 = *(undefined8 *)(param_2 + -2);
      puVar6 = (undefined8 *)sqlite3DbMallocZero(*param_1,0x20);
      if (puVar6 != (undefined8 *)0x0) {
        uVar3 = *param_3;
        uVar4 = param_3[1];
        uVar2 = param_1[0x31];
        *puVar6 = uVar5;
        puVar6[3] = uVar2;
        puVar6[1] = uVar3;
        puVar6[2] = uVar4;
        param_1[0x31] = puVar6;
      }
    }
  }
  return;
}

