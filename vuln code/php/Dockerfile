FROM php:8.3-cli
WORKDIR /app
COPY index.php .
USER www-data
CMD ["php", "-S", "0.0.0.0:8000", "index.php"]
