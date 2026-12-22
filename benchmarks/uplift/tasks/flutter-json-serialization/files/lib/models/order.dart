class Order {
  final String id;
  final int customerId;
  final double total;
  final DateTime createdAt;
  final List<String> itemSkus;
  final String? couponCode;

  const Order({
    required this.id,
    required this.customerId,
    required this.total,
    required this.createdAt,
    required this.itemSkus,
    this.couponCode,
  });

  factory Order.fromJson(Map<String, dynamic> json) {
    return Order(
      id: json['id'] as String,
      customerId: json['customer_id'] as int,
      total: (json['total'] as num).toDouble(),
      createdAt: DateTime.parse(json['created_at'] as String),
      itemSkus: (json['item_skus'] as List<dynamic>).cast<String>(),
      couponCode: json['coupon_code'] as String?,
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'customer_id': customerId,
        'total': total,
        'created_at': createdAt.toUtc().toIso8601String(),
        'item_skus': itemSkus,
        'coupon_code': couponCode,
      };
}
