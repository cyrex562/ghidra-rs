
void grid_fill(void)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  
  piVar3 = &grid;
  iVar1 = 4;
  do {
    piVar3[4] = iVar1;
    iVar2 = iVar1 + 10;
    *piVar3 = iVar1 + -4;
    piVar3[1] = iVar1 + -3;
    piVar3[2] = iVar1 + -2;
    piVar3[3] = iVar1 + -1;
    piVar3 = piVar3 + 5;
    iVar1 = iVar2;
  } while (iVar2 != 0x2c);
  return;
}

