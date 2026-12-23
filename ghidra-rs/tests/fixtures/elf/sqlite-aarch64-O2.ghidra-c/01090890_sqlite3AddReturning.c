
void sqlite3AddReturning(long *param_1,long param_2)

{
  char cVar1;
  long *plVar2;
  long lVar3;
  long *plVar4;
  long lVar5;
  
  lVar5 = *param_1;
  if (param_1[0x29] != 0) {
    sqlite3ErrorMsg(param_1,"cannot use RETURNING in a trigger");
  }
  *(undefined1 *)((long)param_1 + 0xc5) = 1;
  if (lVar5 == 0) {
    plVar2 = (long *)sqlite3Malloc(200);
  }
  else {
    if (199 < *(ushort *)(lVar5 + 0x19c)) {
      plVar2 = *(long **)(lVar5 + 0x1c0);
      if (plVar2 == (long *)0x0) {
        plVar2 = *(long **)(lVar5 + 0x1b8);
        if (plVar2 == (long *)0x0) {
          *(int *)(lVar5 + 0x1b0) = *(int *)(lVar5 + 0x1b0) + 1;
          goto LAB_01090954;
        }
        *(long *)(lVar5 + 0x1b8) = *plVar2;
      }
      else {
        *(long *)(lVar5 + 0x1c0) = *plVar2;
      }
      *(int *)(lVar5 + 0x1a8) = *(int *)(lVar5 + 0x1a8) + 1;
      goto LAB_01090968;
    }
    if (*(int *)(lVar5 + 0x198) == 0) {
      *(int *)(lVar5 + 0x1ac) = *(int *)(lVar5 + 0x1ac) + 1;
    }
    else if (*(char *)(lVar5 + 99) != '\0') goto LAB_010909c8;
LAB_01090954:
    plVar2 = (long *)dbMallocRawFinish(lVar5,200);
  }
  if (plVar2 == (long *)0x0) {
LAB_010909c8:
    if (param_2 == 0) {
      return;
    }
    exprListDeleteNN(lVar5,param_2);
    return;
  }
LAB_01090968:
  plVar2[0x18] = 0;
  plVar2[5] = 0;
  plVar2[4] = 0;
  plVar2[7] = 0;
  plVar2[6] = 0;
  plVar2[9] = 0;
  plVar2[8] = 0;
  plVar2[0xb] = 0;
  plVar2[10] = 0;
  plVar2[0xd] = 0;
  plVar2[0xc] = 0;
  plVar2[0xf] = 0;
  plVar2[0xe] = 0;
  plVar2[0x11] = 0;
  plVar2[0x10] = 0;
  plVar2[0x13] = 0;
  plVar2[0x12] = 0;
  plVar2[0x15] = 0;
  plVar2[0x14] = 0;
  plVar2[0x17] = 0;
  plVar2[0x16] = 0;
  plVar2[3] = 0;
  plVar2[2] = 0;
  lVar3 = *param_1;
  param_1[0x16] = (long)plVar2;
  *plVar2 = (long)param_1;
  plVar2[1] = param_2;
  if (lVar3 == 0) {
    plVar4 = (long *)sqlite3Malloc(0x18);
  }
  else {
    plVar4 = (long *)sqlite3DbMallocRawNN(lVar3,0x18);
  }
  if (plVar4 == (long *)0x0) {
    sqlite3DeleteReturning(*param_1,plVar2);
    cVar1 = *(char *)(lVar5 + 99);
  }
  else {
    lVar3 = param_1[0x30];
    param_1[0x30] = (long)plVar4;
    *plVar4 = lVar3;
    plVar4[1] = (long)plVar2;
    plVar4[2] = (long)sqlite3DeleteReturning;
    cVar1 = *(char *)(lVar5 + 99);
  }
  if (cVar1 == '\0') {
    plVar4 = plVar2 + 2;
    *plVar4 = (long)"sqlite_returning";
    *(undefined2 *)(plVar2 + 4) = 0x295;
    lVar3 = *(long *)(lVar5 + 0x20);
    *(undefined1 *)((long)plVar2 + 0x22) = 1;
    *(undefined1 *)(plVar2 + 0xb) = 0x95;
    lVar3 = *(long *)(lVar3 + 0x38);
    plVar2[0xc] = (long)plVar4;
    plVar2[0x11] = param_2;
    plVar2[8] = lVar3;
    plVar2[9] = (long)(plVar2 + 0xb);
    plVar2[7] = lVar3;
    plVar2 = (long *)sqlite3HashInsert(lVar3 + 0x38,"sqlite_returning",plVar4);
    if (((plVar2 == plVar4) && (*(char *)(lVar5 + 99) == '\0')) && (*(char *)(lVar5 + 100) == '\0'))
    {
      *(undefined1 *)(lVar5 + 99) = 1;
      if (0 < *(int *)(lVar5 + 0xdc)) {
        *(undefined4 *)(lVar5 + 400) = 1;
      }
      *(undefined2 *)(lVar5 + 0x19c) = 0;
      *(int *)(lVar5 + 0x198) = *(int *)(lVar5 + 0x198) + 1;
      if (*(long *)(lVar5 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar5 + 0x158) + 0x18) = 7;
      }
    }
  }
  return;
}

