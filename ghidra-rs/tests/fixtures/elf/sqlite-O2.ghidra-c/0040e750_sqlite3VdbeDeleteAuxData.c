
void sqlite3VdbeDeleteAuxData(undefined8 param_1,int *param_2,int param_3,uint param_4)

{
  uint uVar1;
  int *piVar2;
  int *piVar3;
  
  piVar2 = *(int **)param_2;
  if (piVar2 != (int *)0x0) {
    do {
      piVar3 = piVar2;
      if (-1 < param_3) {
        do {
          piVar2 = piVar3;
          if (param_3 == *piVar3) {
LAB_0040e7d7:
            uVar1 = piVar2[1];
            if ((-1 < (int)uVar1) && ((0x1f < (int)uVar1 || ((param_4 >> (uVar1 & 0x1f) & 1) == 0)))
               ) break;
          }
          else {
            piVar2 = *(int **)(piVar3 + 6);
            if (piVar2 == (int *)0x0) {
              return;
            }
            if (*piVar2 == param_3) {
              param_2 = piVar3 + 6;
              goto LAB_0040e7d7;
            }
          }
          piVar3 = *(int **)(piVar2 + 6);
          param_2 = piVar2 + 6;
          if (piVar3 == (int *)0x0) {
            return;
          }
        } while( true );
      }
      if (*(code **)(piVar2 + 4) != (code *)0x0) {
        (**(code **)(piVar2 + 4))(*(undefined8 *)(piVar2 + 2));
      }
      *(undefined8 *)param_2 = *(undefined8 *)(piVar2 + 6);
      sqlite3DbFreeNN(param_1,piVar2);
      piVar2 = *(int **)param_2;
    } while (piVar2 != (int *)0x0);
  }
  return;
}

