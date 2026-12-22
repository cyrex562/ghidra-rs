
int * sqlite3SrcListDup(undefined8 param_1,int *param_2,undefined4 param_3)

{
  int *piVar1;
  byte bVar2;
  int *piVar3;
  undefined8 uVar4;
  long lVar5;
  int *piVar6;
  int iVar7;
  int *piVar8;
  
  if (param_2 != (int *)0x0) {
    lVar5 = 0x78;
    if (0 < *param_2) {
      lVar5 = (long)((*param_2 + -1) * 0x70 + 0x78);
    }
    piVar3 = (int *)sqlite3DbMallocRawNN(param_1,lVar5);
    if (piVar3 != (int *)0x0) {
      iVar7 = *param_2;
      piVar3[1] = iVar7;
      *piVar3 = iVar7;
      if (*param_2 < 1) {
        return piVar3;
      }
      iVar7 = 0;
      piVar6 = piVar3 + 2;
      piVar8 = param_2 + 2;
      do {
        uVar4 = *(undefined8 *)(piVar8 + 2);
        *(undefined8 *)piVar6 = *(undefined8 *)piVar8;
        uVar4 = sqlite3DbStrDup(param_1,uVar4);
        *(undefined8 *)(piVar6 + 2) = uVar4;
        uVar4 = sqlite3DbStrDup(param_1,*(undefined8 *)(piVar8 + 4));
        *(undefined8 *)(piVar6 + 4) = uVar4;
        uVar4 = sqlite3DbStrDup(param_1,*(undefined8 *)(piVar8 + 6));
        *(undefined8 *)(piVar6 + 6) = uVar4;
        piVar6[0xf] = piVar8[0xf];
        piVar6[0x10] = piVar8[0x10];
        piVar6[0xc] = piVar8[0xc];
        piVar6[0xd] = piVar8[0xd];
        bVar2 = *(byte *)((long)piVar3 + (long)iVar7 * 0x70 + 0x45);
        if ((bVar2 & 2) != 0) {
          uVar4 = sqlite3DbStrDup(param_1,*(undefined8 *)(piVar8 + 0x18));
          *(undefined8 *)(piVar6 + 0x18) = uVar4;
          bVar2 = *(byte *)((long)piVar3 + (long)iVar7 * 0x70 + 0x45);
        }
        piVar1 = *(int **)(piVar8 + 0x1a);
        *(int **)(piVar6 + 0x1a) = piVar1;
        if ((char)bVar2 < '\0') {
          *piVar1 = *piVar1 + 1;
        }
        if ((bVar2 & 4) != 0) {
          uVar4 = sqlite3ExprListDup(param_1,*(undefined8 *)(piVar8 + 0x18),param_3);
          *(undefined8 *)(piVar6 + 0x18) = uVar4;
        }
        lVar5 = *(long *)(piVar8 + 8);
        *(long *)(piVar6 + 8) = lVar5;
        if (lVar5 != 0) {
          *(int *)(lVar5 + 0x2c) = *(int *)(lVar5 + 0x2c) + 1;
        }
        uVar4 = sqlite3SelectDup(param_1,*(undefined8 *)(piVar8 + 10),param_3);
        lVar5 = *(long *)(piVar8 + 0x12);
        *(undefined8 *)(piVar6 + 10) = uVar4;
        uVar4 = 0;
        if (lVar5 != 0) {
          uVar4 = exprDup(param_1,lVar5,param_3,0);
        }
        *(undefined8 *)(piVar6 + 0x12) = uVar4;
        iVar7 = iVar7 + 1;
        uVar4 = sqlite3IdListDup(param_1,*(undefined8 *)(piVar8 + 0x14));
        *(undefined8 *)(piVar6 + 0x14) = uVar4;
        *(undefined8 *)(piVar6 + 0x16) = *(undefined8 *)(piVar8 + 0x16);
        piVar6 = piVar6 + 0x1c;
        piVar8 = piVar8 + 0x1c;
      } while (iVar7 < *param_2);
      return piVar3;
    }
  }
  return (int *)0x0;
}

