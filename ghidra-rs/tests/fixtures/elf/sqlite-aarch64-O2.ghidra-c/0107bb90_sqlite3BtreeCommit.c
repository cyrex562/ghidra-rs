
void sqlite3BtreeCommit(undefined8 *param_1)

{
  int iVar1;
  
  *(undefined8 *)(param_1[1] + 8) = *param_1;
  iVar1 = sqlite3BtreeCommitPhaseOne(param_1,0);
  if (iVar1 == 0) {
    sqlite3BtreeCommitPhaseTwo(param_1,0);
    return;
  }
  return;
}

