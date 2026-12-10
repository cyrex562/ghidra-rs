
/* classify(geo::Shape const*) */

int classify(Shape *param_1)

{
  void *local_58;
  void *local_48;
  Square *local_38;
  int local_14;
  
  if (param_1 == (Shape *)0x0) {
    local_38 = (Square *)0x0;
  }
  else {
    local_38 = __dynamic_cast(param_1,(__class_type_info *)&geo::Shape::typeinfo,
                              (__class_type_info *)&geo::Square::typeinfo,0);
  }
  if (local_38 == (Square *)0x0) {
    if (param_1 == (Shape *)0x0) {
      local_48 = (void *)0x0;
    }
    else {
      local_48 = __dynamic_cast(param_1,(__class_type_info *)&geo::Shape::typeinfo,
                                (__class_type_info *)&geo::Rect::typeinfo,0);
    }
    if (local_48 == (void *)0x0) {
      if (param_1 == (Shape *)0x0) {
        local_58 = (void *)0x0;
      }
      else {
        local_58 = __dynamic_cast(param_1,(__class_type_info *)&geo::Shape::typeinfo,
                                  (__class_type_info *)&geo::Circle::typeinfo,0);
      }
      if (local_58 == (void *)0x0) {
        local_14 = 0;
      }
      else {
        local_14 = 300;
      }
    }
    else {
      local_14 = 200;
    }
  }
  else {
    local_14 = geo::Square::side(local_38);
    local_14 = local_14 + 100;
  }
  return local_14;
}

