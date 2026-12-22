
void pcache1Destroy(long *param_1)

{
  long lVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  
  lVar1 = *param_1;
  if ((int)param_1[7] != 0) {
    pcache1TruncateUnsafe(param_1,0);
  }
  iVar2 = (int)param_1[4];
  iVar4 = (int)((ulong)*(undefined8 *)(lVar1 + 8) >> 0x20);
  iVar3 = (int)*(undefined8 *)(lVar1 + 8) - (int)((ulong)param_1[4] >> 0x20);
  *(ulong *)(lVar1 + 8) = CONCAT44(iVar4 - iVar2,iVar3);
  *(int *)(lVar1 + 0x10) = (iVar2 - iVar4) + 10 + iVar3;
  pcache1EnforceMaxPage(param_1);
  sqlite3_free(param_1[10]);
  sqlite3_free(param_1[8]);
  sqlite3_free(param_1);
  return;
}

