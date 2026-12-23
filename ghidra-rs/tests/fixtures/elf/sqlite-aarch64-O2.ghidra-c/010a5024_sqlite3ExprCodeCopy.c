
void sqlite3ExprCodeCopy(long *param_1,long param_2,int param_3)

{
  int iVar1;
  char cVar2;
  int iVar3;
  long lVar4;
  long lVar5;
  undefined1 uVar6;
  undefined1 *puVar7;
  long lVar8;
  
  lVar8 = *param_1;
  if (param_2 == 0) {
    lVar4 = 0;
    cVar2 = *(char *)(lVar8 + 99);
  }
  else {
    lVar4 = exprDup(lVar8,param_2,0,0);
    cVar2 = *(char *)(lVar8 + 99);
  }
  if (((cVar2 == '\0') && (param_1[2] != 0)) &&
     (iVar3 = sqlite3ExprCodeTarget(param_1,lVar4,param_3), iVar3 != param_3)) {
    if ((lVar4 == 0) || ((*(byte *)(lVar4 + 6) >> 5 & 1) == 0)) {
      uVar6 = 0x4f;
    }
    else {
      uVar6 = 0x4e;
    }
    lVar5 = param_1[2];
    iVar1 = *(int *)(lVar5 + 0x98);
    if (iVar1 < *(int *)(lVar5 + 0x9c)) {
      puVar7 = (undefined1 *)(*(long *)(lVar5 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar5 + 0x98) = iVar1 + 1;
      *puVar7 = uVar6;
      *(undefined2 *)(puVar7 + 2) = 0;
      *(int *)(puVar7 + 4) = iVar3;
      *(int *)(puVar7 + 8) = param_3;
      *(undefined4 *)(puVar7 + 0xc) = 0;
      *(undefined8 *)(puVar7 + 0x10) = 0;
      puVar7[1] = 0;
    }
    else {
      growOp3();
    }
  }
  if (lVar4 == 0) {
    return;
  }
  sqlite3ExprDeleteNN(lVar8,lVar4);
  return;
}

