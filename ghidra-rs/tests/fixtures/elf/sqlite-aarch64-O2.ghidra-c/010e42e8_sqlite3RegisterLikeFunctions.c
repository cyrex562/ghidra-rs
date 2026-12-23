
void sqlite3RegisterLikeFunctions(undefined8 param_1,int param_2)

{
  undefined4 *puVar1;
  long lVar2;
  uint uVar3;
  
  puVar1 = &likeInfoNorm;
  if (param_2 != 0) {
    puVar1 = &likeInfoAlt;
  }
  uVar3 = 4;
  if (param_2 != 0) {
    uVar3 = 0xc;
  }
  sqlite3CreateFunc(param_1,"like",2,1,puVar1,likeFunc,0,0,0,0,0);
  sqlite3CreateFunc(param_1,"like",3,1,puVar1,likeFunc,0,0,0,0,0);
  lVar2 = sqlite3FindFunction(param_1,"like",2,1,0);
  *(uint *)(lVar2 + 4) = *(uint *)(lVar2 + 4) | uVar3;
  lVar2 = sqlite3FindFunction(param_1,"like",3,1,0);
  *(uint *)(lVar2 + 4) = *(uint *)(lVar2 + 4) | uVar3;
  return;
}

