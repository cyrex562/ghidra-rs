
/* WARNING: Instruction at (ram,0x0001072e) overlaps instruction at (ram,0x00010729)
    */
/* WARNING: Switch with 1 destination removed at 0x00010741 */

undefined4 nested_switch(uint param_1)

{
  undefined2 *puVar1;
  int unaff_EBX;
  undefined2 in_SS;
  
  puVar1 = (undefined2 *)0x1072b;
  if (5 < param_1) {
    return 0xffffffff;
  }
  do {
    puVar1 = (undefined2 *)((int)puVar1 + *(int *)(puVar1 + param_1 * 2));
    *(char *)(unaff_EBX + -0x57cf7ab) = *(char *)(unaff_EBX + -0x57cf7ab) + (char)puVar1;
    *puVar1 = in_SS;
                    /* WARNING (jumptable): Sanity check requires truncation of jumptable */
  } while( true );
}

