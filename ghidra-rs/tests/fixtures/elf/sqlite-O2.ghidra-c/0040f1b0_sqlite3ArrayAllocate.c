
long sqlite3ArrayAllocate(undefined8 param_1,long param_2,uint param_3,int *param_4,int *param_5)

{
  uint uVar1;
  long lVar2;
  ulong uVar3;
  undefined8 *puVar4;
  uint uVar5;
  
  uVar3 = (ulong)*param_4;
  *param_5 = *param_4;
  if ((uVar3 - 1 & uVar3) == 0) {
    lVar2 = uVar3 * 2;
    if (uVar3 == 0) {
      lVar2 = 1;
    }
    lVar2 = sqlite3DbRealloc(param_1,param_2,lVar2 * (int)param_3);
    if (lVar2 == 0) {
      *param_5 = -1;
      return param_2;
    }
  }
  else {
    lVar2 = param_2;
  }
  puVar4 = (undefined8 *)(uVar3 * (long)(int)param_3 + lVar2);
  *puVar4 = 0;
  *(undefined8 *)((long)puVar4 + ((ulong)param_3 - 8)) = 0;
  uVar1 = param_3 + ((int)puVar4 - (int)((ulong)(puVar4 + 1) & 0xfffffffffffffff8)) & 0xfffffff8;
  if (7 < uVar1) {
    uVar5 = 0;
    do {
      uVar3 = (ulong)uVar5;
      uVar5 = uVar5 + 8;
      *(undefined8 *)(((ulong)(puVar4 + 1) & 0xfffffffffffffff8) + uVar3) = 0;
    } while (uVar5 < uVar1);
  }
  *param_4 = *param_4 + 1;
  return lVar2;
}

