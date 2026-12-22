
/* WARNING: Removing unreachable block (ram,0x004602e0) */
/* WARNING: Removing unreachable block (ram,0x00460310) */
/* WARNING: Removing unreachable block (ram,0x00460298) */
/* WARNING: Removing unreachable block (ram,0x004602fc) */
/* WARNING: Removing unreachable block (ram,0x004602cc) */
/* WARNING: Removing unreachable block (ram,0x004602b8) */

double __fmax(double __x,double __y)

{
  undefined8 *in_o0;
  undefined8 in_o1;
  undefined8 in_o2;
  double dVar1;
  double dVar2;
  double dVar3;
  double dVar4;
  undefined8 local_res7ef;
  undefined2 local_res7f7;
  undefined8 in_stack_000008c7;
  undefined1 uStack00000000000008d3;
  undefined8 in_stack_00000907;
  undefined1 uStack0000000000000913;
  
  __extendxftf2(in_o1,in_o2);
  dVar1 = __x;
  dVar3 = __y;
  __extendxftf2(in_stack_000008c7,*(undefined2 *)((ulonglong)&uStack00000000000008d3 | 2));
  dVar2 = dVar1;
  dVar4 = dVar3;
  __extendxftf2(in_stack_00000907,*(undefined2 *)((ulonglong)&uStack0000000000000913 | 2));
  FUN_0045ef38(__x,__y,dVar1,dVar3,dVar2,dVar4);
  __trunctfxf2(&local_res7ef);
  *(undefined2 *)(in_o0 + 1) = local_res7f7;
  *in_o0 = local_res7ef;
  return __x;
}

