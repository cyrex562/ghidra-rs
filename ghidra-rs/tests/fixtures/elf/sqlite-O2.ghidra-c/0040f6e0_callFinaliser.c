
void callFinaliser(long param_1,int param_2)

{
  long lVar1;
  long lVar2;
  code *pcVar3;
  long lVar4;
  
  lVar1 = *(long *)(param_1 + 0x238);
  if (lVar1 != 0) {
    *(undefined8 *)(param_1 + 0x238) = 0;
    if (0 < *(int *)(param_1 + 0x214)) {
      lVar4 = 0;
      do {
        lVar2 = *(long *)(lVar1 + lVar4 * 8);
        if ((*(long **)(lVar2 + 0x10) != (long *)0x0) &&
           (pcVar3 = *(code **)(**(long **)(lVar2 + 0x10) + (long)param_2), pcVar3 != (code *)0x0))
        {
          (*pcVar3)();
        }
        *(undefined4 *)(lVar2 + 0x20) = 0;
        lVar4 = lVar4 + 1;
        sqlite3VtabUnlock(lVar2);
      } while ((int)lVar4 < *(int *)(param_1 + 0x214));
    }
    sqlite3DbFreeNN(param_1,lVar1);
    *(undefined4 *)(param_1 + 0x214) = 0;
  }
  return;
}

