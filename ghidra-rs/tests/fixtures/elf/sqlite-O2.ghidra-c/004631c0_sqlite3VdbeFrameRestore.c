
undefined4 sqlite3VdbeFrameRestore(long *param_1)

{
  long *plVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  long lVar5;
  long lVar6;
  
  plVar1 = (long *)*param_1;
  lVar5 = plVar1[0x10];
  if ((lVar5 != 0) && (0 < *(int *)((long)plVar1 + 0x2c))) {
    lVar6 = 0;
    do {
      if (*(long *)(lVar5 + lVar6 * 8) != 0) {
        sqlite3VdbeFreeCursor(plVar1);
        lVar5 = plVar1[0x10];
        *(undefined8 *)(lVar5 + lVar6 * 8) = 0;
      }
      lVar6 = lVar6 + 1;
    } while ((int)lVar6 < *(int *)((long)plVar1 + 0x2c));
  }
  lVar2 = *plVar1;
  lVar3 = plVar1[0x25];
  plVar1[0x12] = param_1[2];
  *(int *)(plVar1 + 0x13) = (int)param_1[0xb];
  lVar5 = param_1[0xb];
  lVar6 = param_1[10];
  plVar1[0xe] = param_1[4];
  lVar4 = param_1[5];
  plVar1[5] = CONCAT44((int)lVar6,(int)((ulong)lVar5 >> 0x20));
  plVar1[0x10] = lVar4;
  *(long *)(lVar2 + 0x38) = param_1[8];
  plVar1[8] = param_1[0xd];
  *(long *)(lVar2 + 0x78) = param_1[0xe];
  while (lVar3 != 0) {
    if (*(code **)(lVar3 + 0x10) != (code *)0x0) {
      (**(code **)(lVar3 + 0x10))(*(undefined8 *)(lVar3 + 8));
    }
    plVar1[0x25] = *(long *)(lVar3 + 0x18);
    sqlite3DbFreeNN(lVar2,lVar3);
    lVar3 = plVar1[0x25];
  }
  plVar1[0x25] = param_1[9];
  param_1[9] = 0;
  return *(undefined4 *)((long)param_1 + 0x54);
}

