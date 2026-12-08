package crypto.falcon

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.falcon.FalconKeyGenerationParameters
import org.bouncycastle.pqc.crypto.falcon.FalconKeyPairGenerator
import org.bouncycastle.pqc.crypto.falcon.FalconParameters
import org.bouncycastle.pqc.crypto.falcon.FalconPrivateKeyParameters
import org.bouncycastle.pqc.crypto.falcon.FalconPublicKeyParameters
import org.bouncycastle.pqc.crypto.falcon.FalconSigner
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec

object FalconSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def falconWithJcaBouncyCastlePqcProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("Falcon", "BCPQC")
    keyPairGenerator.initialize(FalconParameterSpec.falcon_512, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("Falcon", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def falconWithJcaBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("FALCON-1024", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("FALCON-1024", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def falconWithJcaKeyFactory(): Boolean = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("FALCON", "BC")
    keyPairGenerator.initialize(FalconParameterSpec.falcon_1024)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("FALCON", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("Falcon", "BC")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("FALCON", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def falconWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new FalconKeyPairGenerator()
    keyPairGenerator.init(new FalconKeyGenerationParameters(new SecureRandom(), FalconParameters.falcon_512))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new FalconSigner()
    signer.init(true, keyPair.getPrivate.asInstanceOf[FalconPrivateKeyParameters])
    val signature = signer.generateSignature(message)

    val encodedPublicKey = keyPair.getPublic.asInstanceOf[FalconPublicKeyParameters].getH
    val publicKey = new FalconPublicKeyParameters(FalconParameters.falcon_512, encodedPublicKey)
    val verifier = new FalconSigner()
    verifier.init(false, publicKey)
    verifier.verifySignature(message, signature)
  }

  def falconWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("FALCON-512", "BC")
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("FALCON-512").setProvider("BC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample Falcon Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }

  def falconWithBouncyCastleAlgorithmIdentifierFinder(): String = {
    val algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder().find("FALCON-1024")
    algorithmIdentifier.getAlgorithm.getId
  }
}
