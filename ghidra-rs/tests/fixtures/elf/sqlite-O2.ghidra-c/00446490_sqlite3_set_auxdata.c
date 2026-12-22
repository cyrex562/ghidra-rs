
void sqlite3_set_auxdata(long param_1,int param_2,undefined8 param_3,code *UNRECOVERED_JUMPTABLE)

{
  int iVar1;
  undefined8 *puVar2;
  int *piVar3;
  
  puVar2 = *(undefined8 **)(param_1 + 0x18);
  piVar3 = (int *)puVar2[0x25];
  do {
    if (piVar3 == (int *)0x0) {
      piVar3 = (int *)sqlite3DbMallocZero(*puVar2,0x20);
      if (piVar3 == (int *)0x0) {
        if (UNRECOVERED_JUMPTABLE != (code *)0x0) {
                    /* WARNING: Could not recover jumptable at 0x00446577. Too many branches */
                    /* WARNING: Treating indirect jump as call */
          (*UNRECOVERED_JUMPTABLE)(param_3);
          return;
        }
      }
      else {
        iVar1 = *(int *)(param_1 + 0x20);
        piVar3[1] = param_2;
        *piVar3 = iVar1;
        *(undefined8 *)(piVar3 + 6) = puVar2[0x25];
        iVar1 = *(int *)(param_1 + 0x24);
        puVar2[0x25] = piVar3;
        if (iVar1 == 0) {
          *(undefined4 *)(param_1 + 0x24) = 0xffffffff;
        }
LAB_004464f4:
        *(undefined8 *)(piVar3 + 2) = param_3;
        *(code **)(piVar3 + 4) = UNRECOVERED_JUMPTABLE;
      }
      return;
    }
    if ((piVar3[1] == param_2) && ((*piVar3 == *(int *)(param_1 + 0x20) || (param_2 < 0)))) {
      if (*(code **)(piVar3 + 4) != (code *)0x0) {
        (**(code **)(piVar3 + 4))(*(undefined8 *)(piVar3 + 2));
      }
      goto LAB_004464f4;
    }
    piVar3 = *(int **)(piVar3 + 6);
  } while( true );
}

