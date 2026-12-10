
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */
/* shape_total(int) */

int shape_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  Rect *this;
  Square *this_00;
  Circle *this_01;
  int local_50;
  int local_4c;
  int local_48;
  Rect *local_30;
  Square *local_28;
  Circle *local_20;
  long local_18;
  
  local_18 = ___stack_chk_guard;
  this = operator_new(0x18);
                    /* try { // try from 010209bc to 010209c7 has its CatchHandler @ 01020abc */
  geo::Rect::Rect(this,10,param_1 + 2,3);
  local_30 = this;
  this_00 = operator_new(0x18);
                    /* try { // try from 010209e8 to 010209ef has its CatchHandler @ 01020adc */
  geo::Square::Square(this_00,0xb,param_1 + 1);
  local_28 = this_00;
  this_01 = operator_new(0x10);
                    /* try { // try from 01020a0c to 01020a13 has its CatchHandler @ 01020afc */
  geo::Circle::Circle(this_01,0xc,param_1);
  local_20 = this_01;
  local_48 = 0;
  for (local_4c = 0; local_4c < 3; local_4c = local_4c + 1) {
    iVar1 = (**(code **)(*(long *)(&local_30)[local_4c] + 0x10))();
    iVar2 = (**(code **)(*(long *)(&local_30)[local_4c] + 0x18))();
    iVar3 = classify((Shape *)(&local_30)[local_4c]);
    local_48 = local_48 + iVar1 + iVar2 + iVar3;
  }
  iVar1 = type_name_len((Shape *)local_28);
  geo::Rect::grow(local_30,param_1);
  iVar2 = (**(code **)(*(long *)local_30 + 0x10))();
  iVar3 = geo::Shape::live();
  for (local_50 = 0; local_50 < 3; local_50 = local_50 + 1) {
    if ((&local_30)[local_50] != (Rect *)0x0) {
      (**(code **)(*(long *)(&local_30)[local_50] + 8))();
    }
  }
  iVar4 = geo::Shape::live();
  if (___stack_chk_guard - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - local_18);
  }
  return local_48 + iVar1 + iVar2 + iVar3 + iVar4;
}

