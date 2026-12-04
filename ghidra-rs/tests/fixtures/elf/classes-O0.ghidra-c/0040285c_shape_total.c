
/* WARNING: Removing unreachable block (ram,0x004028ec) */
/* WARNING: Removing unreachable block (ram,0x004028af) */
/* WARNING: Removing unreachable block (ram,0x00402926) */
/* shape_total(int) */

int shape_total(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  Rect *pRVar5;
  Square *this;
  Circle *this_00;
  long in_FS_OFFSET;
  int local_44;
  int local_40;
  int local_3c;
  Rect *local_38;
  Square *local_30;
  Circle *local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  pRVar5 = operator_new(0x18);
  geo::Rect::Rect(pRVar5,10,param_1 + 2,3);
  local_38 = pRVar5;
  this = operator_new(0x18);
  geo::Square::Square(this,0xb,param_1 + 1);
  local_30 = this;
  this_00 = operator_new(0x10);
  geo::Circle::Circle(this_00,0xc,param_1);
  local_28 = this_00;
  local_44 = 0;
  for (local_40 = 0; local_40 < 3; local_40 = local_40 + 1) {
    iVar1 = (**(code **)(*(long *)(&local_38)[local_40] + 0x10))((&local_38)[local_40]);
    iVar2 = (**(code **)(*(long *)(&local_38)[local_40] + 0x18))((&local_38)[local_40]);
    iVar3 = classify((Shape *)(&local_38)[local_40]);
    local_44 = local_44 + iVar3 + iVar1 + iVar2;
  }
  iVar1 = type_name_len((Shape *)local_30);
  geo::Rect::grow(local_38,param_1);
  iVar2 = (**(code **)(*(long *)local_38 + 0x10))(local_38);
  iVar3 = geo::Shape::live();
  for (local_3c = 0; local_3c < 3; local_3c = local_3c + 1) {
    pRVar5 = (&local_38)[local_3c];
    if (pRVar5 != (Rect *)0x0) {
      (**(code **)(*(long *)pRVar5 + 8))(pRVar5);
    }
  }
  iVar4 = geo::Shape::live();
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar4 + local_44 + iVar1 + iVar3 + iVar2;
}

