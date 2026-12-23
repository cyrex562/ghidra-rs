
bool selectWindowRewriteSelectCb(long param_1,long param_2)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *(long *)(param_1 + 0x28);
  lVar2 = *(long *)(lVar1 + 0x20);
  if (lVar2 != param_2) {
    *(long *)(lVar1 + 0x20) = param_2;
    sqlite3WalkSelect();
    *(long *)(lVar1 + 0x20) = lVar2;
  }
  return lVar2 != param_2;
}

