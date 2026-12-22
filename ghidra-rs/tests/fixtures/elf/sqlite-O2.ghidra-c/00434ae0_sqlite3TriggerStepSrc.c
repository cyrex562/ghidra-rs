
long sqlite3TriggerStepSrc(long *param_1,long param_2)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  long lVar6;
  
  lVar6 = *param_1;
  lVar3 = sqlite3DbStrDup(lVar6,*(undefined8 *)(param_2 + 0x18));
  lVar4 = sqlite3SrcListAppend(param_1,0,0,0);
  if (lVar4 == 0) {
    if (lVar3 != 0) {
      sqlite3DbFreeNN(lVar6,lVar3);
    }
  }
  else {
    lVar1 = *(long *)(lVar6 + 0x20);
    lVar2 = *(long *)(*(long *)(param_2 + 8) + 0x28);
    *(long *)(lVar4 + 0x18) = lVar3;
    if (*(long *)(lVar1 + 0x38) != lVar2) {
      *(long *)(lVar4 + 8) = lVar2;
    }
    if (*(long *)(param_2 + 0x20) != 0) {
      uVar5 = sqlite3SrcListDup(lVar6,*(long *)(param_2 + 0x20),0);
      lVar6 = sqlite3SrcListAppendList(param_1,lVar4,uVar5);
      return lVar6;
    }
  }
  return lVar4;
}

