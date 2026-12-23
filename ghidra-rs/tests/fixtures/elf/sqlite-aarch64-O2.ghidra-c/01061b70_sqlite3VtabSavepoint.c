
int sqlite3VtabSavepoint(long param_1,int param_2,int param_3)

{
  int iVar1;
  long lVar2;
  int *piVar3;
  code *pcVar4;
  long lVar5;
  
  if (*(long *)(param_1 + 0x238) == 0) {
LAB_01061c5c:
    iVar1 = 0;
  }
  else {
    lVar5 = 0;
    do {
      while( true ) {
        if (*(int *)(param_1 + 0x214) <= lVar5) goto LAB_01061c5c;
        lVar2 = *(long *)(*(long *)(param_1 + 0x238) + lVar5 * 8);
        if ((*(long *)(lVar2 + 0x10) != 0) &&
           (piVar3 = (int *)**(undefined8 **)(lVar2 + 8), 1 < *piVar3)) break;
        lVar5 = lVar5 + 1;
      }
      *(int *)(lVar2 + 0x18) = *(int *)(lVar2 + 0x18) + 1;
      if (param_2 == 2) {
        pcVar4 = *(code **)(piVar3 + 0x2c);
joined_r0x01061c10:
        if (pcVar4 == (code *)0x0) goto LAB_01061c48;
LAB_01061c20:
        if (*(int *)(lVar2 + 0x20) <= param_3) goto LAB_01061c48;
        iVar1 = (*pcVar4)(*(long *)(lVar2 + 0x10),param_3);
      }
      else {
        if (param_2 != 0) {
          pcVar4 = *(code **)(piVar3 + 0x2a);
          goto joined_r0x01061c10;
        }
        pcVar4 = *(code **)(piVar3 + 0x28);
        *(int *)(lVar2 + 0x20) = param_3 + 1;
        if (pcVar4 != (code *)0x0) goto LAB_01061c20;
LAB_01061c48:
        iVar1 = 0;
      }
      sqlite3VtabUnlock(lVar2);
      lVar5 = lVar5 + 1;
    } while (iVar1 == 0);
  }
  return iVar1;
}

